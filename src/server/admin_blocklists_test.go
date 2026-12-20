package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminBlocklistsPageAndSettingsAction(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "blocklist-admin", "blocklist@example.test")
	if err := store.CreateSession(ctx, admin, "blocklist-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	saved := map[string]any{}
	handler := New(Options{
		Store: store, AdminPath: "administration",
		BlocklistsEnabled: true, BlocklistsAutoUpdate: true, BlocklistsAction: "reject", BlocklistsLogBlocked: true,
		BlocklistSources:   func() []blocklist.Source { return []blocklist.Source{blocklist.BuiltinSource()} },
		SaveServerSettings: func(values map[string]any) error { saved = values; return nil },
	})
	page := httptest.NewRequest(http.MethodGet, "/server/administration/network/blocklists", nil)
	page.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "blocklist-admin-session"})
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("blocklist page status = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, text := range []string{"Blocklists", blocklist.BuiltinID, "Add a source", "Check an IP", "Update all now"} {
		if !strings.Contains(pageResponse.Body.String(), text) {
			t.Errorf("blocklist page omitted %q", text)
		}
	}
	csrf := signedTestCSRF(handler, "blocklist-page-csrf")
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/network/blocklists", strings.NewReader("csrf_token="+csrf+"&action=drop&enabled=false&auto_update=false&reject_message=Denied"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "blocklist-admin-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("settings form status = %d: %s", response.Code, response.Body.String())
	}
	if saved["security.blocklists.action"] != "drop" || saved["security.blocklists.enabled"] != false || saved["security.blocklists.auto_update"] != false || saved["security.blocklists.reject_message"] != "Denied" {
		t.Fatalf("saved blocklist settings = %#v", saved)
	}
}

func TestAdminBlocklistsAPIWorkflow(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "blocklist-api-admin", "blocklist-api@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	sources := []blocklist.Source{blocklist.BuiltinSource()}
	savedSettings := map[string]any{}
	updated := []string{}
	handler := New(Options{
		Store: store, AdminPath: "administration", BlocklistsEnabled: true,
		BlocklistsAction: "reject", BlocklistSources: func() []blocklist.Source { return sources },
		SaveServerSettings: func(values map[string]any) error { savedSettings = values; return nil },
		SaveBlocklistSources: func(values []blocklist.Source) error {
			sources = append([]blocklist.Source(nil), values...)
			return nil
		},
		UpdateBlocklist: func(_ context.Context, id string, force bool) error {
			updated = append(updated, id)
			return nil
		},
	})
	base := "/api/v1/server/administration/network/blocklists"
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	response := request(http.MethodGet, base, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), blocklist.BuiltinID) {
		t.Fatalf("stats response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, base+"/check/192.0.2.1", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"blocked":false`) {
		t.Fatalf("IP check response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, base+"/check/not-an-ip", "")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid IP check status = %d", response.Code)
	}
	response = request(http.MethodPatch, base, `{"enabled":false,"auto_update":false,"log_blocked":false,"action":"drop","reject_message":"Denied"}`)
	if response.Code != http.StatusOK || savedSettings["security.blocklists.action"] != "drop" || savedSettings["security.blocklists.enabled"] != false {
		t.Fatalf("settings patch response = %d, saved=%#v: %s", response.Code, savedSettings, response.Body.String())
	}
	for _, body := range []string{`{"unknown":true}`, `{"action":"ban"}`, `{"enabled":"false"}`, `{}`} {
		response = request(http.MethodPatch, base, body)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid settings %s status = %d, want %d: %s", body, response.Code, http.StatusBadRequest, response.Body.String())
		}
	}
	response = request(http.MethodPost, base+"/sources", `{ "id":"community-test","type":"ip","url":"https://lists.example.test/ips" }`)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"format":"auto"`) || !strings.Contains(response.Body.String(), `"enabled":true`) {
		t.Fatalf("source create response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base+"/sources", `{"id":"community-test","type":"ip","url":"https://lists.example.test/ips"}`)
	if response.Code != http.StatusConflict {
		t.Fatalf("duplicate source status = %d", response.Code)
	}
	response = request(http.MethodPost, base+"/sources", `{"id":"bad","type":"ip","url":"http://lists.example.test/ips"}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unsafe source status = %d", response.Code)
	}
	response = request(http.MethodPatch, base+"/sources/community-test", `{"enabled":false}`)
	if response.Code != http.StatusOK || sources[1].Enabled {
		t.Fatalf("source patch response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPatch, base+"/sources/community-test", `{"id":"changed"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("immutable id status = %d", response.Code)
	}
	response = request(http.MethodPatch, base+"/sources/firehol_level1", `{"enabled":false}`)
	if response.Code != http.StatusForbidden {
		t.Fatalf("built-in source patch status = %d", response.Code)
	}
	response = request(http.MethodPost, base+"/update/community-test", `{ "force": true }`)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled source update status = %d", response.Code)
	}
	response = request(http.MethodPatch, base+"/sources/community-test", `{"enabled":true}`)
	if response.Code != http.StatusOK {
		t.Fatalf("re-enable source response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base+"/update/community-test", `{"force":true }`)
	if response.Code != http.StatusOK || len(updated) != 1 || updated[0] != "community-test" {
		t.Fatalf("source update response = %d, updated=%v: %s", response.Code, updated, response.Body.String())
	}
	response = request(http.MethodPost, base+"/update", `{}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "community-test") {
		t.Fatalf("all source update response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodDelete, base+"/sources/community-test", "")
	if response.Code != http.StatusNoContent || len(sources) != 1 {
		t.Fatalf("source delete response = %d, sources=%v", response.Code, sources)
	}
	response = request(http.MethodDelete, base+"/sources/firehol_level1", "")
	if response.Code != http.StatusForbidden {
		t.Fatalf("built-in source delete status = %d", response.Code)
	}
	response = request(http.MethodGet, base+"/missing/deep/path", "")
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown endpoint status = %d", response.Code)
	}
}
