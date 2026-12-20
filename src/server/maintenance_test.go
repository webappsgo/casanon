package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminMaintenancePageIsReadOnlyAndShowsStateAndPacing(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "maintenance-admin", "maintenance@example.test", "unused-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "maintenance-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, DatabaseHealthy: func() bool { return false }, MaintenanceRetryInterval: 45 * time.Second, MaintenanceMaxAttempts: 4})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "maintenance-admin-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("maintenance page status = %d, want %d", response.Code, http.StatusOK)
	}
	body := response.Body.String()
	for _, want := range []string{"class=\"page-title\">Maintenance", "database_connection", "45s", "Maximum attempts", "4", "read-only", "maintenance"} {
		if !strings.Contains(body, want) {
			t.Errorf("maintenance page is missing %q", want)
		}
	}
	if strings.Contains(body, `action="/server/administration/maintenance"`) {
		t.Fatal("read-only maintenance page rendered a settings action")
	}
	localizedRequest := httptest.NewRequest(http.MethodGet, "/server/administration/maintenance?lang=es", nil)
	localizedRequest.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "maintenance-admin-session"})
	localizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(localizedResponse, localizedRequest)
	if localizedResponse.Code != http.StatusOK || !strings.Contains(localizedResponse.Body.String(), "Estado actual") || !strings.Contains(localizedResponse.Body.String(), "El servidor está en modo de mantenimiento.") {
		t.Fatalf("Spanish maintenance page is not localized: %d %s", localizedResponse.Code, localizedResponse.Body.String())
	}
	writeRequest := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=operator&password=secret"))
	writeResponse := httptest.NewRecorder()
	handler.ServeHTTP(writeResponse, writeRequest)
	if writeResponse.Code != http.StatusServiceUnavailable || writeResponse.Header().Get("X-Maintenance-Mode") != "true" {
		t.Fatalf("authentication write during maintenance = %d, headers %#v", writeResponse.Code, writeResponse.Header())
	}
}

func TestMaintenanceDashboardIsReadOnlyAndSecretSafe(t *testing.T) {
	server := New(Options{
		DatabaseHealthy: func() bool { return false },
		ServerSettings: map[string]any{
			"branding.title":      "Cas anon",
			"contact.admin.email": "operator@example.test",
			"db.password":         "private-value",
		},
		Version: "1.2.3",
	})
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance dashboard status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	body := response.Body.String()
	for _, want := range []string{
		`<main id="main-content"`, `<footer class="admin-footer">`, `class="page-title">Maintenance`,
		`database_connection`, `Database connection failed`, `Automatic recovery is retrying.`,
		`>Maintenance in Progress</span>`, `Skip to main content`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("maintenance dashboard is missing %q", want)
		}
	}
	if strings.Contains(body, "No administrator contact address is available") {
		t.Error("maintenance dashboard showed the missing-contact notice despite a configured address")
	}
	missingContact := New(Options{DatabaseHealthy: func() bool { return false }})
	response = httptest.NewRecorder()
	missingContact.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if !strings.Contains(response.Body.String(), "No administrator contact address is available for maintenance notices.") {
		t.Error("maintenance dashboard did not show the fixed missing-contact notice")
	}
	for _, forbidden := range []string{
		"operator@example.test", "private-value", "admin-navigation", "nav-toggle",
		"admin-notifications", "admin-user-menu", "admin-logout", "csrf_token", "<form",
		"/root/", "diagnostic logs",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("maintenance dashboard contains forbidden content %q", forbidden)
		}
	}
	if strings.Count(body, `<h1 class="page-title">`) != 1 {
		t.Errorf("maintenance dashboard has %d page-title headings, want one", strings.Count(body, `<h1 class="page-title">`))
	}
}

func TestDatabaseMaintenanceBlocksNonDiagnosticReads(t *testing.T) {
	server := New(Options{DatabaseHealthy: func() bool { return false }})
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "Service unavailable") || response.Header().Get("X-Maintenance-Mode") != "true" {
		t.Fatalf("non-diagnostic read response = %d %s", response.Code, response.Body.String())
	}

	for _, locale := range []struct{ language, message string }{
		{language: "en", message: "Service unavailable"},
		{language: "es", message: "Servicio no disponible"},
		{language: "fr", message: "Service indisponible"},
		{language: "de", message: "Dienst nicht verfügbar"},
		{language: "it", message: "Servizio non disponibile"},
		{language: "ar", message: "الخدمة غير متاحة"},
	} {
		apiRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/web?lang="+locale.language, strings.NewReader(`{}`))
		apiResponse := httptest.NewRecorder()
		server.ServeHTTP(apiResponse, apiRequest)
		if apiResponse.Code != http.StatusServiceUnavailable || apiResponse.Header().Get("X-Maintenance-Mode") != "true" || apiResponse.Header().Get("X-Maintenance-Reason") != "database_connection" || apiResponse.Header().Get("Retry-After") == "" {
			t.Fatalf("maintenance API response metadata for %s = %d %#v", locale.language, apiResponse.Code, apiResponse.Header())
		}
		for _, want := range []string{`"ok":false`, `"error":"MAINTENANCE"`, `"message":"` + locale.message + `"`, `"details":{"reason":"database_connection","self_healing":true}`} {
			if !strings.Contains(apiResponse.Body.String(), want) {
				t.Errorf("maintenance API response for %s is missing %q: %s", locale.language, want, apiResponse.Body.String())
			}
		}
	}
}

func TestMaintenanceDashboardLocalizesShellAndUsesRTLForArabic(t *testing.T) {
	server := New(Options{DatabaseHealthy: func() bool { return false }})
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration?lang=fr", nil))
	if !strings.Contains(response.Body.String(), `lang="fr"`) || !strings.Contains(response.Body.String(), `>Maintenance</h1>`) || !strings.Contains(response.Body.String(), "La connexion à la base de données a échoué") {
		t.Fatalf("French maintenance shell is not localized: %s", response.Body.String())
	}
	response = httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration?lang=ar", nil))
	if !strings.Contains(response.Body.String(), `lang="ar" dir="rtl"`) || !strings.Contains(response.Body.String(), "تعذر الاتصال بقاعدة البيانات") {
		t.Fatalf("Arabic maintenance shell is not localized and RTL: %s", response.Body.String())
	}
}

func TestMaintenanceLifecycleSendsConfiguredTemplatesOnce(t *testing.T) {
	databaseHealthy := false
	type sentMessage struct {
		to      string
		subject string
		body    string
	}
	var sent []sentMessage
	server := New(Options{
		DatabaseHealthy:          func() bool { return databaseHealthy },
		MaintenanceRetryInterval: time.Nanosecond,
		MaintenanceMaxAttempts:   1,
		MaintenanceNotifyOnEnter: true,
		MaintenanceNotifyOnExit:  true,
		MaintenanceAppURL:        "https://example.test",
		ProjectName:              "Casanon",
		ConfigDir:                t.TempDir(),
		ContactSettings:          map[string]any{"contact.admin.email": "operator@example.test"},
		EmailAvailable:           func() bool { return true },
		SendContactEmail: func(_ context.Context, to, _, subject, body string) error {
			sent = append(sent, sentMessage{to: to, subject: subject, body: body})
			return nil
		},
	})
	if len(sent) != 1 || !strings.Contains(sent[0].subject, "Maintenance Started") || !strings.Contains(sent[0].body, "database_connection") {
		t.Fatalf("maintenance entry messages = %+v", sent)
	}
	server.RefreshHealthSnapshot(context.Background())
	if len(sent) != 1 {
		t.Fatalf("repeated maintenance refresh sent a duplicate notice: %+v", sent)
	}
	server.RefreshHealthSnapshotAfterProbe(context.Background())
	if len(sent) != 2 || !strings.Contains(sent[1].subject, "Operator Action Needed") || !strings.Contains(sent[1].body, "Attempts made: 1") {
		t.Fatalf("self-healing exhaustion messages = %+v", sent)
	}
	server.RefreshHealthSnapshotAfterProbe(context.Background())
	if len(sent) != 2 {
		t.Fatalf("exhaustion sent a duplicate notice: %+v", sent)
	}
	databaseHealthy = true
	server.RefreshHealthSnapshotAfterProbe(context.Background())
	if len(sent) != 3 || !strings.Contains(sent[2].subject, "Maintenance Recovered") || !strings.Contains(sent[2].body, "self_healing") {
		t.Fatalf("maintenance recovery messages = %+v", sent)
	}
	for _, message := range sent {
		if message.to != "operator@example.test" {
			t.Errorf("maintenance email recipient = %q, want configured admin contact", message.to)
		}
	}
}

func TestMaintenanceOperatorRestartRecoveryIsPersistedAndNotified(t *testing.T) {
	dataDir := t.TempDir()
	New(Options{DataDir: dataDir, DatabaseHealthy: func() bool { return false }})
	statePath := filepath.Join(dataDir, "maintenance.state")
	state, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("maintenance state was not persisted: %v", err)
	}
	if state.Mode().Perm() != 0o600 {
		t.Fatalf("maintenance state permissions = %o, want 600", state.Mode().Perm())
	}
	store, err := storage.Open(context.Background(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	var recoveredTo, recoveredBody string
	New(Options{
		DataDir: dataDir, Store: store, DatabaseHealthy: func() bool { return true },
		MaintenanceNotifyOnExit: true,
		ContactSettings:         map[string]any{"contact.admin.email": "operator@example.test"},
		EmailAvailable:          func() bool { return true },
		SendContactEmail: func(_ context.Context, to, _, subject, body string) error {
			recoveredTo = to
			recoveredBody = subject + "\n" + body
			return nil
		},
	})
	if recoveredTo != "operator@example.test" || !strings.Contains(recoveredBody, "operator_restart") {
		t.Fatalf("operator restart recovery notification = to %q, body %q", recoveredTo, recoveredBody)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("maintenance state remains after recovery, stat error = %v", err)
	}
}

func TestMaintenanceOperatorRestartResetsExhaustedRetryCount(t *testing.T) {
	dataDir := t.TempDir()
	server := New(Options{DataDir: dataDir, DatabaseHealthy: func() bool { return false }, MaintenanceRetryInterval: time.Nanosecond, MaintenanceMaxAttempts: 1})
	server.RefreshHealthSnapshotAfterProbe(context.Background())
	if health := server.HealthSnapshot(); health.Maintenance == nil || !health.Maintenance.SelfHealing.Exhausted || health.Maintenance.SelfHealing.Attempts != 1 {
		t.Fatalf("initial maintenance state = %+v, want exhausted after one attempt", health.Maintenance)
	}
	restarted := New(Options{DataDir: dataDir, DatabaseHealthy: func() bool { return false }, MaintenanceRetryInterval: time.Nanosecond, MaintenanceMaxAttempts: 1})
	health := restarted.HealthSnapshot()
	if health.Maintenance == nil || health.Maintenance.SelfHealing.Exhausted || health.Maintenance.SelfHealing.Attempts != 0 {
		t.Fatalf("restarted maintenance state = %+v, want retries reset", health.Maintenance)
	}
}
