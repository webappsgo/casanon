package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminDisclosurePolicySaveRenderAndReset(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "policy-admin", "policy@example.test")
	session := strings.Repeat("b", 64)
	if err := store.CreateSessionWithMethod(ctx, admin, session, "127.0.0.1", "policy-test", "password"); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{}
	server := New(Options{
		Store: store, AdminPath: "administration", ProjectName: "Casanon", FQDN: "gateway.example.test",
		ServerSettings: settings,
		SaveServerSettings: func(values map[string]any) error {
			for key, value := range values {
				settings[key] = value
			}
			return nil
		},
		DeleteServerSettings: func(keys []string) error {
			for _, key := range keys {
				delete(settings, key)
			}
			return nil
		},
	})
	adminPath := "/server/administration/security/policy"
	page := httptest.NewRecorder()
	server.ServeHTTP(page, adminRequest(http.MethodGet, adminPath, nil, session, ""))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="policy"`) || !strings.Contains(page.Body.String(), "Safe harbor") {
		t.Fatalf("policy editor status = %d or default policy missing", page.Code)
	}
	policy := "# {app_name} at {fqdn}\n\nContact the [research team](https://research.example.test/contact).\n\n<script>alert(1)</script>"
	form := url.Values{"csrf_token": {"unused"}, "policy": {policy}}
	saved := httptest.NewRecorder()
	server.ServeHTTP(saved, adminRequest(http.MethodPost, adminPath, strings.NewReader(form.Encode()), session, ""))
	if saved.Code != http.StatusSeeOther || settings["web.security.policy"] != policy {
		t.Fatalf("policy save status = %d, stored = %#v", saved.Code, settings["web.security.policy"])
	}
	public := httptest.NewRecorder()
	server.ServeHTTP(public, httptest.NewRequest(http.MethodGet, "http://example.test/server/security/policy", nil))
	for _, expected := range []string{"Casanon at gateway.example.test", "research team"} {
		if !strings.Contains(public.Body.String(), expected) {
			t.Errorf("public policy missing %q: %s", expected, public.Body.String())
		}
	}
	if strings.Contains(public.Body.String(), `href="https://research.example.test/contact"`) || strings.Contains(public.Body.String(), "https://research.example.test/contact") || strings.Contains(public.Body.String(), "<script>") {
		t.Fatalf("public policy retained unsafe content: %s", public.Body.String())
	}
	resetForm := url.Values{"csrf_token": {"unused"}}
	reset := httptest.NewRecorder()
	server.ServeHTTP(reset, adminRequest(http.MethodPost, adminPath+"/reset", strings.NewReader(resetForm.Encode()), session, ""))
	if reset.Code != http.StatusSeeOther {
		t.Fatalf("policy reset status = %d: %s", reset.Code, reset.Body.String())
	}
	if _, exists := settings["web.security.policy"]; exists {
		t.Fatal("policy reset did not remove the override")
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	apiPath := "/api/v1/server/administration/security/policy"
	request := httptest.NewRequest(http.MethodGet, apiPath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	apiGet := httptest.NewRecorder()
	server.ServeHTTP(apiGet, request)
	if apiGet.Code != http.StatusOK || !strings.Contains(apiGet.Body.String(), `"is_default":true`) {
		t.Fatalf("policy API GET = %d %s", apiGet.Code, apiGet.Body.String())
	}
	request = httptest.NewRequest(http.MethodPut, apiPath, strings.NewReader(`{"policy":"# API policy"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	apiPut := httptest.NewRecorder()
	server.ServeHTTP(apiPut, request)
	if apiPut.Code != http.StatusOK || settings["web.security.policy"] != "# API policy" {
		t.Fatalf("policy API PUT = %d %s; stored = %#v", apiPut.Code, apiPut.Body.String(), settings["web.security.policy"])
	}
	request = httptest.NewRequest(http.MethodDelete, apiPath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	apiDelete := httptest.NewRecorder()
	server.ServeHTTP(apiDelete, request)
	if apiDelete.Code != http.StatusOK || !strings.Contains(apiDelete.Body.String(), `"is_default":true`) {
		t.Fatalf("policy API DELETE = %d %s", apiDelete.Code, apiDelete.Body.String())
	}
}
