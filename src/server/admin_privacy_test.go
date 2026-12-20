package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminPrivacyPageSavesValidatedForm(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	defer func() { _ = store.Close() }()
	values := url.Values{}
	for _, key := range privacySettingKeys() {
		value := config.DefaultPrivacySettings()[key]
		switch typed := value.(type) {
		case bool:
			if typed {
				values.Add(key, "false")
				values.Add(key, "true")
			} else {
				values.Set(key, "false")
			}
		case string:
			values.Set(key, typed)
		default:
			encoded, err := json.Marshal(typed)
			if err != nil {
				t.Fatalf("marshal default %s: %v", key, err)
			}
			values.Set(key, string(encoded))
		}
	}
	var saved map[string]any
	server := &Server{csrfSecret: []byte("01234567890123456789012345678901"), options: Options{Store: store, AdminPath: "administration", SaveServerSettings: func(settings map[string]any) error {
		saved = settings
		return nil
	}}, store: store, adminPath: "administration"}
	csrf := signedTestCSRF(server, "privacy-csrf-token")
	values.Set("csrf_token", csrf)
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	server.adminPrivacyPage(response, request, admin)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "saved=1") {
		t.Fatalf("privacy settings save = %d, Location=%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if saved["privacy.data.sold"] != config.DefaultPrivacySettings()["privacy.data.sold"] || saved["privacy.consent.show_preferences"] != config.DefaultPrivacySettings()["privacy.consent.show_preferences"] {
		t.Fatalf("saved privacy values do not match defaults: %#v", saved)
	}
}

func TestAdminPrivacyPageRendersConfiguredValuesAsEscapedText(t *testing.T) {
	server := &Server{options: Options{AdminPath: "administration", ServerSettings: map[string]any{
		"privacy.data.sold": true, "privacy.consent.message": `<script>alert("x")</script>`,
	}}, adminPath: "administration"}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/privacy", nil)
	response := httptest.NewRecorder()
	server.adminPrivacyPage(response, request, storage.Admin{Username: "operator"})
	page := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(page, "Data policies") || !strings.Contains(page, `checked`) || !strings.Contains(page, "&lt;script&gt;") || strings.Contains(page, `<script>alert`) {
		t.Fatalf("privacy page = %d %s", response.Code, page)
	}
}

func TestAdminPrivacyAPIReadsAndAppliesPartialUpdate(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	var saved map[string]any
	server := &Server{options: Options{Store: store, AdminPath: "administration", SaveServerSettings: func(values map[string]any) error { saved = values; return nil }}, store: store, adminPath: "administration"}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/privacy", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.adminPrivacyAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"stored_on_server":true`) || !strings.Contains(response.Body.String(), `"analytics_enabled":true`) {
		t.Fatalf("privacy API GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/privacy", strings.NewReader(`{"settings":{"privacy":{"data":{"sold":true},"consent":{"policy_version":"v2"}}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	server.adminPrivacyAPI(response, request)
	if response.Code != http.StatusOK || saved["privacy.data.sold"] != true || saved["privacy.consent.policy_version"] != "v2" || !strings.Contains(response.Body.String(), `"sold":true`) {
		t.Fatalf("privacy API PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
}

func TestAdminPrivacyAPIRejectsInvalidAndReadOnlyValuesWithoutSaving(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	saved := false
	server := &Server{options: Options{Store: store, AdminPath: "administration", SaveServerSettings: func(map[string]any) error { saved = true; return nil }}, store: store, adminPath: "administration"}
	for _, body := range []string{
		`{"settings":{"privacy":{"consent":{"policy_version":"bad/version"}}}}`,
		`{"settings":{"privacy":{"data":{"stored_on_server":false}}}}`,
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/privacy", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		server.adminPrivacyAPI(response, request)
		if response.Code != http.StatusBadRequest || saved {
			t.Fatalf("invalid privacy PATCH = %d %s; saved=%t", response.Code, response.Body.String(), saved)
		}
	}
}
