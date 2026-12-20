package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminContactSettingsAPIPersistsAndAppliesPartialChanges(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "contact-settings-admin", "contact-settings@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	saved := make(map[string]any)
	handler := New(Options{
		Store: store, AdminPath: "administration", ContactEnabled: true, ContactCaptcha: "simple",
		ContactSettings: map[string]any{"contact.general.email": "old@example.test"},
		SaveServerSettings: func(values map[string]any) error {
			for key, value := range values {
				saved[key] = value
			}
			return nil
		},
	})
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/pages/contact", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	response := request(http.MethodPatch, `{"enabled":false,"recipient_email":"reports@example.test","captcha":"hcaptcha"}`)
	if response.Code != http.StatusOK || saved["page.contact.enabled"] != false || saved["contact.general.email"] != "reports@example.test" || saved["page.contact.captcha"] != "hcaptcha" {
		t.Fatalf("contact PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/administration/pages/contact", nil))
	if page.Code != http.StatusSeeOther {
		t.Fatalf("anonymous contact editor = %d, want login redirect", page.Code)
	}
	response = request(http.MethodPatch, `{"recipient_email":"invalid"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid contact mailbox status = %d, want 422: %s", response.Code, response.Body.String())
	}
}
