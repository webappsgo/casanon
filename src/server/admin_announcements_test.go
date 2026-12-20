package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAnnouncementPageRendersConfiguredMessagesAsEscapedFormValues(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(context.Background(), admin, "announcement-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration", ServerSettings: map[string]any{
		"web.announcements.enabled":  true,
		"web.announcements.messages": []any{map[string]any{"id": "maintenance", "type": "warning", "title": `<script>`, "message": "Scheduled work", "start": "2026-12-16T12:00:00Z", "end": "2026-12-16T13:00:00Z", "dismissible": true}},
	}})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/announcements", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "announcement-session"})
	response := httptest.NewRecorder()
	handler.adminAnnouncementsPage(response, request)
	page := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(page, "Announcement 1") || !strings.Contains(page, "New announcement") || !strings.Contains(page, `&lt;script&gt;`) || strings.Contains(page, `<script></script>`) {
		t.Fatalf("announcement page = %d %s", response.Code, page)
	}
}

func TestAnnouncementsAPIReadsAndReplacesValidatedSettings(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	var saved map[string]any
	handler := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(values map[string]any) error {
		saved = values
		return nil
	}})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/announcements", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.adminAnnouncementsAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"enabled":true`) || !strings.Contains(response.Body.String(), `"messages":[]`) {
		t.Fatalf("announcements GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/announcements", strings.NewReader(`{"web":{"announcements":{"enabled":false,"messages":[{"id":"maintenance","type":"warning","title":"Maintenance","message":"Scheduled work","start":"2026-12-16T12:00:00Z","end":"2026-12-16T13:00:00Z","dismissible":true}]}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.adminAnnouncementsAPI(response, request)
	if response.Code != http.StatusOK || saved["web.announcements.enabled"] != false {
		t.Fatalf("announcements PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
	messages, ok := saved["web.announcements.messages"].([]any)
	if !ok || len(messages) != 1 || !strings.Contains(response.Body.String(), `"id":"maintenance"`) {
		t.Fatalf("saved announcements = %#v", saved)
	}
}

func TestAnnouncementsAPIRejectsInvalidMessagesWithoutSaving(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	saved := false
	handler := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(map[string]any) error { saved = true; return nil }})
	for _, body := range []string{
		`{"web":{"announcements":{"enabled":true,"messages":[{"id":"","type":"warning","title":"","message":"","start":"","end":"","dismissible":false}]}}}`,
		`{"web":{"announcements":{"enabled":true,"messages":[{"id":"x","type":"bad","title":"","message":"","start":"","end":"","dismissible":false}]}}}`,
		`{"web":{"announcements":{"enabled":true,"messages":[{"id":"x","type":"info","title":"","message":"","start":"2026-12-16T12:00:00Z","end":"2026-12-16T12:00:00Z","dismissible":false}]}}}`,
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/announcements", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.adminAnnouncementsAPI(response, request)
		if response.Code != http.StatusUnprocessableEntity || saved {
			t.Fatalf("invalid announcements PATCH = %d %s; saved=%t", response.Code, response.Body.String(), saved)
		}
	}
}

func TestSaveAdminAnnouncementsRejectsCrossOriginRequest(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(context.Background(), admin, "announcement-csrf-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	saved := false
	handler := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(map[string]any) error {
		saved = true
		return nil
	}})
	form := url.Values{"csrf_token": {"csrf-value"}, "web.announcements.enabled": {"false"}}
	request := sameOriginTestRequest(http.MethodPost, "http://example.test/server/administration/announcements", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.test")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "announcement-csrf-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response := httptest.NewRecorder()
	handler.saveAdminAnnouncementsPage(response, request)
	if response.Code != http.StatusForbidden || saved {
		t.Fatalf("cross-origin announcement save = %d; saved=%t", response.Code, saved)
	}
}

func TestParseAnnouncementFormSupportsCheckboxesAndDeletion(t *testing.T) {
	values := map[string][]string{
		"web.announcements.enabled":                {"false"},
		"web.announcements.messages.0.id":          {"remove-me"},
		"web.announcements.messages.0.delete":      {"true"},
		"web.announcements.messages.1.id":          {"keep-me"},
		"web.announcements.messages.1.type":        {"success"},
		"web.announcements.messages.1.title":       {"Done"},
		"web.announcements.messages.1.message":     {"Ready"},
		"web.announcements.messages.1.start":       {"2020-01-01T00:00:00Z"},
		"web.announcements.messages.1.end":         {"2099-01-01T00:00:00Z"},
		"web.announcements.messages.1.dismissible": {"false", "true"},
	}
	settings, err := parseAnnouncementForm(values)
	if err != nil || settings.Enabled || len(settings.Messages) != 1 || settings.Messages[0].ID != "keep-me" || !settings.Messages[0].Dismissible {
		t.Fatalf("parseAnnouncementForm() = %#v, %v", settings, err)
	}
}

func TestPublicAnnouncementsRenderAndDismissWithStableID(t *testing.T) {
	settings := map[string]any{
		"web.announcements.enabled":  true,
		"web.announcements.messages": []any{map[string]any{"id": "notice-1", "type": "info", "title": "Service notice", "message": "Maintenance window", "start": "2020-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z", "dismissible": true}},
	}
	handler := New(Options{ServerSettings: settings})
	request := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	response := httptest.NewRecorder()
	handler.renderPublicPage(response, request, PublicPage{Title: "About", Description: "About Casanon"})
	page := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(page, `class="status-banner announcement-banner`) || !strings.Contains(page, "Maintenance window") || !strings.Contains(page, `action="/server/announcements/dismiss"`) {
		t.Fatalf("public page = %d %s", response.Code, page)
	}
	csrfCookie := response.Result().Cookies()
	var csrf string
	for _, cookie := range csrfCookie {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("public page did not issue a CSRF cookie")
	}
	form := url.Values{"id": {"notice-1"}, "csrf_token": {csrf}, "return_to": {"/server/about"}}
	request = sameOriginTestRequest(http.MethodPost, "http://example.test/server/announcements/dismiss", strings.NewReader(form.Encode()))
	request.Header.Set("Origin", "http://example.test")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.dismissAnnouncement(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/about" {
		t.Fatalf("dismiss response = %d %s", response.Code, response.Body.String())
	}
	var dismissal *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == announcementDismissalCookie("notice-1") {
			dismissal = cookie
		}
	}
	if dismissal == nil || dismissal.Value != "1" {
		t.Fatal("dismissal did not persist a cookie keyed by the announcement ID")
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	request.AddCookie(dismissal)
	if active := handler.activeAnnouncements(request); len(active) != 0 {
		t.Fatalf("active announcements after dismissal = %#v", active)
	}
}
