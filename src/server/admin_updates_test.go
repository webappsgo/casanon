package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

type recordingUpdateOperations struct {
	snapshot     map[string]any
	dismissedID  int64
	dismissed    string
	checks       int
	applications int
	restarts     int
}

func (u *recordingUpdateOperations) Snapshot(context.Context, int64) (map[string]any, error) {
	return u.snapshot, nil
}

func (u *recordingUpdateOperations) Check(context.Context) (map[string]any, error) {
	u.checks++
	return map[string]any{"current": "1.0.0", "latest": "1.1.0", "channel": "stable", "update_available": true}, nil
}

func (u *recordingUpdateOperations) Apply(context.Context) (map[string]any, error) {
	u.applications++
	return map[string]any{"state": "staged", "version": "1.1.0"}, nil
}

func (u *recordingUpdateOperations) Dismiss(_ context.Context, adminID int64, version string) error {
	u.dismissedID, u.dismissed = adminID, version
	return nil
}

func (u *recordingUpdateOperations) Restart(context.Context) error {
	u.restarts++
	return nil
}

func TestAdminUpdatesAPIRequiresTokenAndHandlesSettingsActions(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "maintainer", "maintainer@example.net", "unused-password-hash")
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
	operations := &recordingUpdateOperations{snapshot: map[string]any{"current": "1.0.0", "latest": "1.1.0", "channel": "stable", "status": "available", "update_available": true}}
	var saved map[string]any
	handler := New(Options{
		Store: store, Version: "1.0.0", Updates: operations,
		ServerSettings:     map[string]any{"update.branch": "stable", "update.auto_install": false, "update.defer_days": 0, "update.cli_min_version": "", "update.agent_min_version": ""},
		SaveServerSettings: func(values map[string]any) error { saved = values; return nil },
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated updates GET status = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"available"`) {
		t.Fatalf("updates GET = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"update":{"branch":"beta","defer_days":3}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || saved["update.branch"] != "beta" || saved["update.defer_days"] != float64(3) {
		t.Fatalf("updates PATCH = %d %s; saved %v", response.Code, response.Body.String(), saved)
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"update":{"unknown":true}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown update setting status = %d", response.Code)
	}

	for _, action := range []struct {
		path string
		body string
		want int
	}{{"check", "", http.StatusOK}, {"apply", `{"confirm":"UPDATE"}`, http.StatusAccepted}, {"dismiss", `{"version":"1.1.0"}`, http.StatusOK}} {
		request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/"+action.path, strings.NewReader(action.body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != action.want {
			t.Errorf("updates %s status = %d, want %d: %s", action.path, response.Code, action.want, response.Body.String())
		}
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("restart API = %d %s", response.Code, response.Body.String())
	}
	if operations.checks != 1 || operations.applications != 1 || operations.restarts != 2 || operations.dismissedID != admin.ID || operations.dismissed != "1.1.0" {
		t.Fatalf("update operations calls = checks %d, apply %d, restart %d, dismiss %d/%q", operations.checks, operations.applications, operations.restarts, operations.dismissedID, operations.dismissed)
	}
	var envelope map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || envelope["ok"] != true {
		t.Fatalf("restart envelope = %v, %v", envelope, err)
	}
}

func TestAdminUpdatesPageRendersAccessibleActionsAndUsesCSRF(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "maintainer", "maintainer@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "update-page-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	operations := &recordingUpdateOperations{snapshot: map[string]any{"current": "1.0.0", "latest": "1.1.0", "channel": "stable", "status": "available", "update_available": true, "update_pending": true}}
	handler := New(Options{Store: store, Version: "1.0.0", Updates: operations, ServerSettings: map[string]any{"update.branch": "stable", "update.defer_days": 0}})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "update-page-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, fragment := range []string{`name="update.branch"`, `name="update.auto_install"`, `name="update.defer_days"`, `name="update.cli_min_version"`, `name="update.agent_min_version"`, `/updates/check`, `/updates/apply`, `/updates/dismiss`, `/server/administration/restart`, `name="csrf_token"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("Updates page missing %q (status %d)", fragment, response.Code)
		}
	}
}
