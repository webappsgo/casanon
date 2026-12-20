package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestParseSecuritySettingsJSONValidatesAndEncodesDurationTypes(t *testing.T) {
	values, err := parseSecuritySettingsJSON(map[string]any{
		"security": map[string]any{
			"account_lockout": map[string]any{"soft_lock_duration": 900},
			"ip_block":        map[string]any{"enabled": false, "first_duration": 7200},
		},
		"web":   map[string]any{"hsts": map[string]any{"max_age_seconds": 31536000}},
		"limit": map[string]any{"read": map[string]any{"requests": 240}},
	})
	if err != nil {
		t.Fatalf("parseSecuritySettingsJSON(): %v", err)
	}
	if values["security.account_lockout.soft_lock_duration"] != "15m" || values["security.ip_block.first_duration"] != "2h" {
		t.Fatalf("duration settings were not stored as duration strings: %#v", values)
	}
	if values["web.hsts.max_age_seconds"] != 31536000 {
		t.Fatalf("HSTS seconds setting changed type: %#v", values["web.hsts.max_age_seconds"])
	}
	if values["security.ip_block.enabled"] != false || values["limit.read.requests"] != 240 {
		t.Fatalf("security settings were not decoded: %#v", values)
	}
}

func TestAdminSecuritySettingsPageAndAPIWorkflow(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "security-settings-admin", "security-settings@example.test")
	if err := store.CreateSession(ctx, admin, "security-settings-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{Store: store, SaveServerSettings: func(values map[string]any) error {
		saved = values
		return nil
	}})
	page := httptest.NewRequest(http.MethodGet, "/server/administration/security/settings", nil)
	page.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "security-settings-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Rate limit: global") {
		t.Fatalf("security settings page = %d: %s", response.Code, response.Body.String())
	}
	csrf := signedTestCSRF(handler, "security-settings-csrf")
	form := sameOriginTestRequest(http.MethodPost, "/server/administration/security/settings", strings.NewReader("csrf_token="+csrf+"&server.admin_path=administration&security.ip_block.enabled=false&security.ip_block.first_duration=3600"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "security-settings-session"})
	form.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, form)
	if response.Code != http.StatusSeeOther || saved["security.ip_block.enabled"] != false || saved["security.ip_block.first_duration"] != "1h" {
		t.Fatalf("security settings save = %d, saved=%#v: %s", response.Code, saved, response.Body.String())
	}
	api := func(method, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/api/v1/server/administration/security/settings", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	response = api(http.MethodGet, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"admin_path":"administration"`) {
		t.Fatalf("security settings API GET = %d: %s", response.Code, response.Body.String())
	}
	response = api(http.MethodPatch, `{"security":{"ip_block":{"enabled":true}}}`)
	if response.Code != http.StatusOK || saved["security.ip_block.enabled"] != true {
		t.Fatalf("security settings API PATCH = %d, saved=%#v: %s", response.Code, saved, response.Body.String())
	}
	response = api(http.MethodPatch, `{"security":{"unknown":true}}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown security setting status = %d: %s", response.Code, response.Body.String())
	}
}

func TestParseSecuritySettingsRejectsUnknownAndInvalidValues(t *testing.T) {
	for name, input := range map[string]map[string]any{
		"unknown":            {"security": map[string]any{"unknown": true}},
		"invalid admin path": {"server": map[string]any{"admin_path": "bad/path"}},
		"invalid CORS":       {"web": map[string]any{"cors": "not-an-origin"}},
		"negative duration":  {"security": map[string]any{"ip_block": map[string]any{"first_duration": -1}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseSecuritySettingsJSON(flattenSettings(input)); err == nil {
				t.Fatalf("parseSecuritySettingsJSON(%#v) succeeded", input)
			}
		})
	}
}

func TestCurrentSecuritySettingsIncludesConfiguredAndDefaultValues(t *testing.T) {
	server := &Server{options: Options{ServerSettings: map[string]any{
		"security.ip_block.enabled":        false,
		"security.ip_block.first_duration": "2h",
		"web.cors":                         "",
	}}, adminPath: "administration"}
	settings := server.currentSecuritySettings()
	if settings["security.ip_block.enabled"] != false || settings["security.ip_block.first_duration"] != int64(7200) || settings["web.cors"] != "" {
		t.Fatalf("current security settings = %#v", settings)
	}
	if settings["security.account_lockout.soft_lock_attempts"] != 5 || settings["limit.read.requests"] != 120 {
		t.Fatalf("default security settings are missing: %#v", settings)
	}
}

func TestSecuritySettingsPageRendersEveryPolicySection(t *testing.T) {
	server := &Server{options: Options{AdminPath: "administration", ServerSettings: map[string]any{}}, adminPath: "administration"}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/settings", nil)
	response := httptest.NewRecorder()
	server.renderAdminSecuritySettingsPage(response, request, storageAdminForSecurityTest(), nil, "", http.StatusOK)
	for _, want := range []string{"Security settings", "Account lockout", "IP blocking", "Rate limit: read", "web.hsts.max_age_seconds", "security.ip_block.first_duration"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("security settings page missing %q", want)
		}
	}
}

func storageAdminForSecurityTest() storage.Admin {
	return storage.Admin{ID: 1, Username: "admin"}
}
