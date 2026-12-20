package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminNotificationsPageShowsPolicyAndSavesWithoutJavaScript(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	var saved map[string]any
	settings := map[string]any{
		"notify.email.events_backup_complete":  false,
		"notify.email.events_update_available": false,
	}
	handler := New(Options{
		Store: store, AdminPath: "administration", ServerSettings: settings,
		EmailAvailable: func() bool { return true },
		SaveServerSettings: func(values map[string]any) error {
			saved = values
			return nil
		},
	})
	if err := store.CreateSession(t.Context(), admin, "notifications-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	csrf := signedTestCSRF(handler, "notifications-csrf")

	request := httptest.NewRequest(http.MethodGet, "/server/administration/notifications", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "notifications-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Certificate expiring") || !strings.Contains(response.Body.String(), `name="notify.email.ssl_expiring_days"`) || !strings.Contains(response.Body.String(), `name="notify.webui.position"`) || !strings.Contains(response.Body.String(), `data-position="top-right"`) || strings.Contains(response.Body.String(), "workflow is not available") {
		t.Fatalf("notifications page = %d %s", response.Code, response.Body.String())
	}

	form := url.Values{
		"csrf_token":                             {csrf},
		"notify.email.events_backup_complete":    {"false", "true"},
		"notify.email.events_backup_failed":      {"true"},
		"notify.email.events_ssl_expiring":       {"false"},
		"notify.email.ssl_expiring_days":         {"3"},
		"notify.email.events_ssl_renewal_failed": {"true"},
		"notify.email.events_security_alert":     {"false"},
		"notify.email.events_password_changed":   {"true"},
		"notify.email.events_update_available":   {"true"},
		"notify.webui.position":                  {"bottom-left"},
		"notify.webui.duration":                  {"0"},
		"notify.webui.warning_duration":          {"9"},
	}
	for key, value := range adminNotificationDefaults {
		if !form.Has(key) {
			form.Set(key, fmt.Sprint(value))
		}
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "notifications-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/notifications?saved=1") {
		t.Fatalf("notifications form = %d %q %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if saved["notify.email.events_backup_complete"] != true || saved["notify.email.events_ssl_expiring"] != false || saved["notify.email.ssl_expiring_days"] != int64(3) || saved["notify.email.events_update_available"] != true || saved["notify.webui.position"] != "bottom-left" || saved["notify.webui.duration"] != int64(0) || saved["notify.webui.warning_duration"] != int64(9) {
		t.Fatalf("saved notification settings = %#v", saved)
	}
}

func TestAdminNotificationsRejectsInvalidExpiryThreshold(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(t.Context(), admin, "notifications-invalid-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	saved := false
	handler := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(map[string]any) error { saved = true; return nil }})
	csrf := signedTestCSRF(handler, "notifications-csrf")
	form := url.Values{
		"csrf_token":                             {csrf},
		"notify.email.events_backup_complete":    {"false"},
		"notify.email.events_backup_failed":      {"true"},
		"notify.email.events_ssl_expiring":       {"true"},
		"notify.email.ssl_expiring_days":         {"30"},
		"notify.email.events_ssl_renewal_failed": {"true"},
		"notify.email.events_security_alert":     {"true"},
		"notify.email.events_password_changed":   {"true"},
		"notify.email.events_update_available":   {"false"},
		"notify.webui.position":                  {"top-right"},
		"notify.webui.duration":                  {"3"},
		"notify.webui.warning_duration":          {"5"},
	}
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "notifications-invalid-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || saved {
		t.Fatalf("invalid expiry threshold response = %d, saved=%t", response.Code, saved)
	}
}

func TestAdminNotificationsAPIReadsAndUpdatesPolicy(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	var saved map[string]any
	handler := New(Options{
		Store: store, AdminPath: "administration",
		SaveServerSettings: func(values map[string]any) error {
			saved = values
			return nil
		},
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"events_backup_failed":true`) || !strings.Contains(response.Body.String(), `"events_password_changed":true`) || !strings.Contains(response.Body.String(), `"position":"top-right"`) || strings.Contains(response.Body.String(), "smtp_password") {
		t.Fatalf("notification API GET = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"settings":{"notify":{"email":{"events_ssl_expiring":false,"ssl_expiring_days":3},"webui":{"position":"bottom-right","duration":0,"warning_duration":11}}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || saved["notify.email.events_ssl_expiring"] != false || saved["notify.email.ssl_expiring_days"] != int64(3) || saved["notify.webui.position"] != "bottom-right" || saved["notify.webui.duration"] != int64(0) || saved["notify.webui.warning_duration"] != int64(11) {
		t.Fatalf("notification API PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"settings":{"notify":{"retention_days":45,"database_error":{"failures":5,"repeat":"12h"},"disk_low":{"threshold_percent":90,"repeat":"6h"}}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || saved["notify.retention_days"] != int64(45) || saved["notify.database_error.failures"] != int64(5) || saved["notify.database_error.repeat"] != "12h" || saved["notify.disk_low.threshold_percent"] != int64(90) {
		t.Fatalf("operational notification settings PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"settings":{"notify":{"email":{"ssl_expiring_days":30}}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid notification API PATCH = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"settings":{"notify":{"retention_days":0}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid retention API PATCH = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminNotificationHistoryPersistsAndScopesOwners(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	first, err := store.CreateAdminNotification(context.Background(), admin.ID, storage.AdminNotification{Type: "warning", Title: "Certificate expiring", Message: "Expires soon", Link: "/server/administration/ssl"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	items, err := store.AdminNotifications(context.Background(), admin.ID, false, 30)
	if err != nil || len(items) != 1 || items[0].ID != first.ID || items[0].Read || items[0].CreatedAt.IsZero() {
		t.Fatalf("persisted notifications = %#v, err=%v", items, err)
	}
	if err := store.MarkAdminNotificationRead(context.Background(), admin.ID+999, first.ID); err == nil {
		t.Fatal("another administrator marked this notification read")
	}
	if err := store.MarkAdminNotificationRead(context.Background(), admin.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	items, err = store.AdminNotifications(context.Background(), admin.ID, false, 30)
	if err != nil || len(items) != 1 || !items[0].Read {
		t.Fatalf("read notification = %#v, err=%v", items, err)
	}
	if err := store.ClearAdminNotifications(context.Background(), admin.ID); err != nil {
		t.Fatal(err)
	}
	items, err = store.AdminNotifications(context.Background(), admin.ID, false, 30)
	if err != nil || len(items) != 0 {
		t.Fatalf("cleared notifications = %#v, err=%v", items, err)
	}
}

func TestAdminNotificationPreferencesMergeAndKeepSecurityRequired(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.SaveAdminNotificationPreferences(context.Background(), admin.ID, storage.AdminNotificationPreferencePatch{
		"webui": {"backup_failed": false}, "email": {"backup_failed": false},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAdminNotificationPreferences(context.Background(), admin.ID, storage.AdminNotificationPreferencePatch{
		"webui": {"backup_complete": false},
	}); err != nil {
		t.Fatal(err)
	}
	preferences, err := store.AdminNotificationPreferences(context.Background(), admin.ID)
	if err != nil || preferences.WebUI["backup_failed"] || preferences.Email["backup_failed"] || preferences.WebUI["backup_complete"] {
		t.Fatalf("merged preferences = %#v, err=%v", preferences, err)
	}
	if _, exists := preferences.WebUI["login_alert"]; exists {
		t.Fatal("required security event was persisted or returned")
	}
	if err := store.SaveAdminNotificationPreferences(context.Background(), admin.ID, storage.AdminNotificationPreferencePatch{"email": {"login_alert": false}}); err == nil {
		t.Fatal("required security preference was disabled")
	}
}

func TestAdminNotificationPreferencesAPIUsesPartialUpdates(t *testing.T) {
	store, admin, token := emailAdminFixture(t)
	handler := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/alice/notifications/preferences", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.SetPathValue("admin_username", admin.Username)
	response := httptest.NewRecorder()
	handler.adminNotificationPreferencesAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"login_alert":true`) || !strings.Contains(response.Body.String(), `"required":["login_alert"`) {
		t.Fatalf("notification preference GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/alice/notifications/preferences", strings.NewReader(`{"notifications":{"webui":{"backup_failed":false}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("admin_username", admin.Username)
	response = httptest.NewRecorder()
	handler.adminNotificationPreferencesAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"backup_failed":false`) || !strings.Contains(response.Body.String(), `"backup_complete":true`) {
		t.Fatalf("notification preference PATCH = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/alice/notifications/preferences", strings.NewReader(`{"notifications":{"webui":{"login_alert":false}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("admin_username", admin.Username)
	response = httptest.NewRecorder()
	handler.adminNotificationPreferencesAPI(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Required security notification") {
		t.Fatalf("required preference PATCH = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminNotificationCreationHonorsWebUIPreference(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.SaveAdminNotificationPreferences(context.Background(), admin.ID, storage.AdminNotificationPreferencePatch{
		"webui": {"backup_failed": false},
	}); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration"})
	if err := handler.createAdminNotificationForAdmin(context.Background(), admin, "backup_failed", storage.AdminNotification{Type: "error", Title: "Backup failed", Message: "The backup failed."}); err != nil {
		t.Fatal(err)
	}
	items, err := store.AdminNotifications(context.Background(), admin.ID, false, 30)
	if err != nil || len(items) != 0 {
		t.Fatalf("disabled WebUI notification history = %#v, err=%v", items, err)
	}
}

func TestAdminNotificationHistoryAPIIsOwnerScoped(t *testing.T) {
	store, admin, token := emailAdminFixture(t)
	item, err := store.CreateAdminNotification(context.Background(), admin.ID, storage.AdminNotification{Type: "info", Title: "Update available", Message: "A new version is ready."}, 30)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/admin/notifications?unread=true", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.SetPathValue("admin_username", admin.Username)
	response := httptest.NewRecorder()
	handler.adminNotificationHistoryAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), item.ID) || !strings.Contains(response.Body.String(), `"read":false`) {
		t.Fatalf("notification history API GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/admin/notifications/"+item.ID+"/read", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.SetPathValue("admin_username", admin.Username)
	request.SetPathValue("notification_id", item.ID)
	response = httptest.NewRecorder()
	handler.adminNotificationHistoryAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("notification read API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/admin/notifications", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.SetPathValue("admin_username", admin.Username)
	response = httptest.NewRecorder()
	handler.adminNotificationHistoryAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("notification clear API = %d %s", response.Code, response.Body.String())
	}
	items, err := store.AdminNotifications(context.Background(), admin.ID, false, 30)
	if err != nil || len(items) != 0 {
		t.Fatalf("notifications after API clear = %#v, err=%v", items, err)
	}
}

func TestAdminPersonalNotificationRoutesDispatchThroughScopedFallback(t *testing.T) {
	store, admin, token := emailAdminFixture(t)
	item, err := store.CreateAdminNotification(context.Background(), admin.ID, storage.AdminNotification{
		Type: "security", Title: "Recovery key used", Message: "One key was used.",
	}, 30)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration"})
	if err := store.CreateSession(t.Context(), admin, "personal-notification-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	csrf := signedTestCSRF(handler, "personal-notification-csrf")
	request := httptest.NewRequest(http.MethodGet, "/server/administration/"+admin.Username+"/notifications", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "personal-notification-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Recovery key used") {
		t.Fatalf("personal notification page = %d %s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/"+admin.Username+"/notifications/"+url.PathEscape(item.ID)+"/read", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "personal-notification-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("mark personal notification read = %d %s", response.Code, response.Body.String())
	}
	items, err := store.AdminNotifications(context.Background(), admin.ID, false, 30)
	if err != nil || len(items) != 1 || !items[0].Read {
		t.Fatalf("personal notification read state = %#v, err=%v", items, err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/"+admin.Username+"/notifications", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Recovery key used") {
		t.Fatalf("personal notification API GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/"+admin.Username+"/notifications", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("personal notification API DELETE = %d %s", response.Code, response.Body.String())
	}
}
