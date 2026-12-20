package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
	_ "modernc.org/sqlite"
)

func TestRecordAdminLoginNotificationWritesAuditContext(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := storage.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	otherAdmin, err := store.CreateAdmin(ctx, "operator", "operator@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, otherAdmin.ID); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	request := httptest.NewRequest("POST", "/server/auth/login", nil)
	request.Header.Set("User-Agent", "casanon-test-client")
	handler.recordAdminLoginNotification(request, admin, "totp", boolPointer(true))
	handler.recordAdminTokenAudit(request, admin, "token.rotated", storage.AdminToken{ID: 1, Name: "profile", Scope: "global"})

	database, err := sql.Open("sqlite", filepath.Join(dataDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	var actorID, actorIP, details string
	if err := database.QueryRowContext(ctx, `SELECT actor_id, actor_ip, details FROM audit_log WHERE action = 'admin.login' ORDER BY id DESC LIMIT 1`).Scan(&actorID, &actorIP, &details); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"admin_username":"steward"`, `"auth_method":"totp"`, `"mfa_used":true`, `"user_agent":"casanon-test-client"`} {
		if !strings.Contains(details, expected) {
			t.Errorf("login audit details %q do not include %s", details, expected)
		}
	}
	if actorID != "1" || actorIP != "192.0.2.1" {
		t.Errorf("login audit actor = %q, IP = %q", actorID, actorIP)
	}
	var tokenDetails string
	if err := database.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action = 'admin.token_regenerated' ORDER BY id DESC LIMIT 1`).Scan(&tokenDetails); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tokenDetails, `"admin_username":"steward"`) {
		t.Errorf("token regeneration audit details = %q", tokenDetails)
	}
	notifications, err := store.AdminNotifications(ctx, otherAdmin.ID, false, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 1 || notifications[0].Type != "security" || notifications[0].Title != "Administrator signed in" {
		t.Errorf("other administrator login notifications = %+v", notifications)
	}
}

func TestAdminLogoutWritesSessionDurationAuditEvent(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := storage.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	otherAdmin, err := store.CreateAdmin(ctx, "operator", "operator@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, otherAdmin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAdminNotificationPreferences(ctx, otherAdmin.ID, storage.AdminNotificationPreferencePatch{
		"webui": {"admin.logout": true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSessionWithMethod(ctx, admin, "logout-session", "192.0.2.1", "test-agent", "password"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	handler.csrfSecret = []byte("01234567890123456789012345678901")
	request := sameOriginTestRequest("POST", "/server/auth/logout", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "logout-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("logout response = %d %s", response.Code, response.Body.String())
	}
	database, err := sql.Open("sqlite", filepath.Join(dataDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	var actorID, actorIP, details string
	if err := database.QueryRowContext(ctx, `SELECT actor_id, actor_ip, details FROM audit_log WHERE action = 'admin.logout' ORDER BY id DESC LIMIT 1`).Scan(&actorID, &actorIP, &details); err != nil {
		t.Fatal(err)
	}
	if actorID != "1" || actorIP != "192.0.2.1" || !strings.Contains(details, `"session_duration_seconds":`) {
		t.Errorf("logout audit actor=%q IP=%q details=%q", actorID, actorIP, details)
	}
	notifications, err := store.AdminNotifications(ctx, otherAdmin.ID, false, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 1 || notifications[0].Type != "security" || notifications[0].Title != "Administrator signed out" {
		t.Errorf("other administrator logout notifications = %+v", notifications)
	}
}
