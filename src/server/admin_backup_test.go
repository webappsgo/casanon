package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/common/i18n"
	"github.com/webappsgo/casanon/src/storage"
)

type backupAdminStub struct {
	created    int
	tested     BackupAdminTestRequest
	restored   BackupAdminRestoreRequest
	restoreErr error
}

func (b *backupAdminStub) List(context.Context) ([]BackupAdminRecord, error) {
	return []BackupAdminRecord{{ID: "id-1", Filename: "casanon_backup_2026-12-01.tar.gz", Type: "full"}}, nil
}
func (b *backupAdminStub) Detail(context.Context, string) (BackupAdminRecord, error) {
	return BackupAdminRecord{ID: "id-1"}, nil
}
func (b *backupAdminStub) Create(context.Context, string) (BackupAdminRecord, error) {
	b.created++
	return BackupAdminRecord{ID: "new"}, nil
}
func (b *backupAdminStub) Delete(context.Context, string) ([]string, error) { return nil, nil }
func (b *backupAdminStub) Download(context.Context, string) (io.ReadCloser, string, int64, error) {
	return io.NopCloser(strings.NewReader("archive")), "backup.tar.gz", 7, nil
}
func (b *backupAdminStub) Test(_ context.Context, request BackupAdminTestRequest) (BackupAdminTestResult, error) {
	b.tested = request
	return BackupAdminTestResult{Passed: true}, nil
}
func (b *backupAdminStub) Restore(_ context.Context, request BackupAdminRestoreRequest) (BackupAdminRestoreResult, error) {
	b.restored = request
	return BackupAdminRestoreResult{}, b.restoreErr
}

func TestAdminBackupRestoreAPIRequiresVersionAcknowledgement(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "backup-version-admin", "backup-version@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	stub := &backupAdminStub{restoreErr: &BackupVersionAcknowledgementError{Warnings: []string{"older archive"}, ArchiveVersion: "1.0.0"}}
	handler := New(Options{Store: store, BackupAdmin: stub})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"backup.tar.gz","confirm":"RESTORE"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"field":"acknowledge_version"`) || !strings.Contains(response.Body.String(), `"warnings":["older archive"]`) {
		t.Fatalf("version acknowledgement response = %d %s", response.Code, response.Body.String())
	}
}
func (b *backupAdminStub) Settings(context.Context) (map[string]any, error) {
	return map[string]any{"backup": map[string]any{"enabled": true}}, nil
}
func (b *backupAdminStub) SaveSettings(_ context.Context, values map[string]any) (map[string]any, error) {
	return values, nil
}
func (b *backupAdminStub) SetPassword(context.Context, int64, string, string) error { return nil }
func (b *backupAdminStub) RemovePassword(context.Context, int64, string) error      { return nil }
func (b *backupAdminStub) ApplyRetention(context.Context) error                     { return nil }

func TestAdminBackupAPIAuthorizesAndLists(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "backup-admin", "backup@example.test", "unused-hash")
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
	stub := &backupAdminStub{}
	handler := New(Options{Store: store, BackupAdmin: stub})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status = %d", response.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "casanon_backup_2026-12-01.tar.gz") {
		t.Fatalf("authenticated list = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminBackupRestoreRejectsMissingTypedConfirmation(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "backup-admin", "backup@example.test", "unused-hash")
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
	stub := &backupAdminStub{}
	handler := New(Options{Store: store, BackupAdmin: stub})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/backup/restore", strings.NewReader(`{"backup_file":"backup.tar.gz","confirm":"restore"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid restore status = %d, body %s", response.Code, response.Body.String())
	}
	if stub.restored.BackupFile != "" {
		t.Fatal("restore callback ran for an invalid confirmation")
	}
}

func TestAdminBackupRestoreAcceptedPageUsesLocalizedSharedShellAndRefresh(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "backup-restore-admin", "backup-restore@example.test")
	if err := store.CreateSession(ctx, admin, "backup-restore-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration", BackupAdmin: &backupAdminStub{}})
	csrf := signedTestCSRF(handler, "backup-restore-csrf")
	form := url.Values{"backup_file": {"backup.tar.gz"}, "confirm": {"RESTORE"}, "csrf_token": {csrf}}
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		t.Run(language, func(t *testing.T) {
			request := sameOriginTestRequest(http.MethodPost, "/server/administration/backup/restore", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Accept-Language", language)
			if got := preferredLanguage(request); got != language {
				t.Fatalf("preferredLanguage() = %q, want %q", got, language)
			}
			request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "backup-restore-session"})
			request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			body := response.Body.String()
			for _, expected := range []string{
				`<html lang="` + language + `" dir="` + i18n.Direction(language) + `"`,
				`<meta http-equiv="refresh" content="5; url=/server/administration/backup">`,
				`<main id="main-content"`,
				`<h1 class="page-title">` + i18n.T(language, "backup.restore.accepted.title") + `</h1>`,
				i18n.T(language, "backup.restore.accepted.message"),
			} {
				if !strings.Contains(body, expected) {
					rootStart := strings.Index(body, "<html")
					if rootStart < 0 {
						rootStart = 0
					}
					rootEnd := strings.Index(body[rootStart:], ">")
					if rootEnd < 0 {
						rootEnd = len(body) - rootStart
					}
					t.Errorf("restore response is missing %q; root element is %q", expected, body[rootStart:rootStart+rootEnd+1])
				}
			}
			if response.Code != http.StatusAccepted || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("restore response = %d %q, want 202 HTML", response.Code, response.Header().Get("Content-Type"))
			}
		})
	}
}

func TestValidateBackupFileRejectsPathTraversal(t *testing.T) {
	for _, filename := range []string{"../backup.tar.gz", "/tmp/backup.tar.gz", "folder\\backup.tar.gz"} {
		if validateBackupFile(filename, false) == nil {
			t.Errorf("accepted unsafe backup filename %q", filename)
		}
	}
}

func TestBackupSettingsValidatorsRejectUnknownAndInvalidValues(t *testing.T) {
	for _, input := range []map[string]any{
		{}, {"backup": "invalid"}, {"other": map[string]any{}},
		{"backup": map[string]any{"enabled": "yes"}},
		{"backup": map[string]any{"schedule": "not cron"}},
		{"backup": map[string]any{"retention": "invalid"}},
		{"backup": map[string]any{"retention": map[string]any{"unknown": 1}}},
		{"backup": map[string]any{"retention": map[string]any{"max_backups": 0}}},
		{"backup": map[string]any{"retention": map[string]any{"keep_weekly": 53}}},
		{"backup": map[string]any{"retention": map[string]any{"max_total_size": "invalid"}}},
	} {
		if err := validateBackupSettings(input); err == nil {
			t.Errorf("validateBackupSettings accepted %#v", input)
		}
	}
	valid := map[string]any{"backup": map[string]any{
		"enabled": true, "hourly_enabled": false, "schedule": "0 2 * * *",
		"retention": map[string]any{"max_backups": 10.0, "keep_weekly": "4", "keep_monthly": float64(12), "keep_yearly": float64(2), "max_total_size": "10GB"},
	}}
	if err := validateBackupSettings(valid); err != nil {
		t.Fatalf("validateBackupSettings rejected valid settings: %v", err)
	}
	if err := validateBackupSettings(map[string]any{"backup": map[string]any{"retention": map[string]any{"max_backups": 1.5}}}); err == nil {
		t.Fatal("fractional retention count was accepted")
	}
	for input, want := range map[any]int{float64(5): 5, "7": 7} {
		if got, err := numericSetting(input); err != nil || got != want {
			t.Errorf("numericSetting(%v) = %d, %v; want %d", input, got, err, want)
		}
	}
	for _, input := range []any{float64(1.5), "bad", true} {
		if _, err := numericSetting(input); err == nil {
			t.Errorf("numericSetting(%v) succeeded", input)
		}
	}
}

func TestBackupFormHelpersAndDerivedSettingGuard(t *testing.T) {
	for input, want := range map[string]bool{"0": true, "off": true, "disabled": true, "15GB": true, "invalid": false} {
		if got := validBackupSize(input); got != want {
			t.Errorf("validBackupSize(%q) = %v, want %v", input, got, want)
		}
	}
	if !containsBackupDerivedSetting(map[string]any{"backup": map[string]any{"encryption": map[string]any{"enabled": true}}}) || containsBackupDerivedSetting(map[string]any{"backup": map[string]any{"enabled": true}}) {
		t.Fatal("backup derived setting detection is incorrect")
	}
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Form = url.Values{"enabled": {"false", "true"}}
	if !formBool(request, "enabled") || formBool(request, "missing") {
		t.Fatal("formBool did not select the true value or reject an absent field")
	}
}
