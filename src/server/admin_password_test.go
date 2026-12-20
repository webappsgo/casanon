package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
	_ "modernc.org/sqlite"
)

func TestAdminPasswordChangeAPIEnforcesPolicyAndChangesPassword(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	store, err := storage.Open(ctx, storeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	oldPassword := "correct horse battery staple"
	oldHash, err := auth.HashPassword(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.test", oldHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "api-password-session-one", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "api-password-session-two", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var notifiedTo, notificationBody string
	handler := New(Options{
		Store:          store,
		FQDN:           "example.test",
		EmailAvailable: func() bool { return true },
		SendContactEmail: func(_ context.Context, to, _, _, body string) error {
			notifiedTo = to
			notificationBody = body
			return nil
		},
		ServerSettings: map[string]any{"security.password.min_length": 12, "security.password.history_count": 2},
	})
	path := "/api/v1/server/administration/steward/profile/password"
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"`+oldPassword+`","new_password":"short"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("weak password response = %d %s", response.Code, response.Body.String())
	}
	newPassword := "correct horse battery staple 2"
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"`+oldPassword+`","new_password":"`+newPassword+`"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("password change response = %d %s", response.Code, response.Body.String())
	}
	for _, session := range []string{"api-password-session-one", "api-password-session-two"} {
		if _, err := store.AdminForSession(ctx, session); err == nil {
			t.Errorf("password change left other session %q active", session)
		}
	}
	if notifiedTo != "steward@example.test" || !strings.Contains(notificationBody, "password was changed") {
		t.Errorf("password change notification = to %q, body %q", notifiedTo, notificationBody)
	}
	notifications, err := store.AdminNotifications(ctx, admin.ID, false, storage.DefaultAdminNotificationRetentionDays)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "security" || notifications[0].Title != "Password changed" {
		t.Errorf("password-change notification history = %#v, err=%v", notifications, err)
	}
	auditDB, err := sql.Open("sqlite", filepath.Join(storeDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditDB.Close() }()
	var auditCount int
	if err := auditDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'admin.password_changed' AND actor_id = ?`, admin.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("password-change audit events = %d, want exactly one", auditCount)
	}
	_, storedHash, err := store.AuthenticateAdmin(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := auth.VerifyPassword(storedHash, newPassword)
	if err != nil || !valid {
		t.Fatalf("new password verification = %t, err=%v", valid, err)
	}
	if _, err := store.AdminPasswordHistory(ctx, admin.ID, 2); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"`+newPassword+`","new_password":"`+oldPassword+`"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("recently used password response = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminPasswordPolicyComplianceUpgrades(t *testing.T) {
	server := &Server{options: Options{ServerSettings: map[string]any{"compliance.hipaa": true}}}
	policy := server.adminPasswordPolicy()
	if policy.minLength != 12 || !policy.uppercase || !policy.number || !policy.special || policy.historyCount != 12 {
		t.Fatalf("compliance password policy = %+v", policy)
	}
	if policy.validate("lowercasepassword") == "" {
		t.Fatal("password missing compliance complexity was accepted")
	}
}

func TestAdminPasswordChangeRejectsUnchangedPasswordWithoutHistory(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	password := "correct horse battery staple"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.test", hash)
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
	handler := New(Options{Store: store, ServerSettings: map[string]any{"security.password.history_count": 0}})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/steward/profile/password", strings.NewReader(`{"current_password":"`+password+`","new_password":"`+password+`"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unchanged password response = %d %s", response.Code, response.Body.String())
	}
	_, storedHash, err := store.AuthenticateAdmin(ctx, admin.Username)
	if err != nil || storedHash != hash {
		t.Fatalf("unchanged password hash = %q, err=%v", storedHash, err)
	}
}
