package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func emailAdminFixture(t *testing.T) (*storage.Store, storage.Admin, string) {
	t.Helper()
	store, err := storage.Open(context.Background(), filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	admin, err := store.CreateAdmin(context.Background(), "steward", "steward@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(context.Background(), admin.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(context.Background(), admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	return store, admin, token
}

func TestAdminEmailAPIHidesAndClearsSMTPPassword(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	var saved map[string]any
	var cleared bool
	handler := New(Options{
		Store: store, AdminPath: "administration",
		ServerSettings: map[string]any{
			"notify.email.smtp_host": "mail.example.test", "notify.email.smtp_port": 587,
			"notify.email.smtp_username": "operator", "notify.email.smtp_tls": "auto",
			"notify.email.from_name": "Casanon", "notify.email.from_email": "no-reply@example.test",
		},
		EmailAvailable:          func() bool { return true },
		EmailPasswordConfigured: func() bool { return true },
		SaveServerSettings:      func(values map[string]any) error { saved = values; return nil },
		SaveSMTPPassword: func(password *string) error {
			cleared = password != nil && *password == ""
			return nil
		},
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/email", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"available":true`) || !strings.Contains(response.Body.String(), `"password_configured":true`) || strings.Contains(response.Body.String(), "smtp_password") {
		t.Fatalf("email settings GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/email", strings.NewReader(`{"smtp":{"host":"relay.example.test","password":null},"from":{"email":"sender@example.test"}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !cleared || saved["notify.email.smtp_host"] != "relay.example.test" || saved["notify.email.from_email"] != "sender@example.test" || strings.Contains(response.Body.String(), "smtp_password") {
		t.Fatalf("email settings PATCH = %d %s; saved=%#v cleared=%t", response.Code, response.Body.String(), saved, cleared)
	}
}

func TestAdminEmailTestUsesNotificationAddressAndMasksRecipient(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	sentTo := ""
	handler := New(Options{
		Store: store, AdminPath: "administration",
		EmailAvailable: func() bool { return true },
		AdminEmailAddresses: func(context.Context, int64) (string, string, error) {
			return "alerts@example.test", "steward@example.test", nil
		},
		SendTestEmail: func(_ context.Context, recipient string) error {
			sentTo = recipient
			return nil
		},
	})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/email/test", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || sentTo != "alerts@example.test" || !strings.Contains(response.Body.String(), `"recipient":"a***@example.test"`) || strings.Contains(response.Body.String(), "alerts@example.test") {
		t.Fatalf("email test = %d %s; sent to %q", response.Code, response.Body.String(), sentTo)
	}
}

func TestAdminEmailSettingsRejectUnknownFieldsWithoutSaving(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	saved := false
	handler := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(map[string]any) error { saved = true; return nil }})
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/email", strings.NewReader(`{"smtp":{"host":"relay.example.test","enabled":true}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || saved {
		t.Fatalf("unknown field response = %d %s; saved=%t", response.Code, response.Body.String(), saved)
	}
}

func TestAdminEmailPageUsesCurrentValuesAndNeverPrefillsPassword(t *testing.T) {
	server := &Server{options: Options{
		AdminPath: "administration",
		ServerSettings: map[string]any{
			"notify.email.smtp_host": "mail.example.test", "notify.email.smtp_port": 465,
			"notify.email.smtp_tls": "auto", "notify.email.from_email": "sender@example.test",
		},
		EmailAvailable:          func() bool { return true },
		EmailPasswordConfigured: func() bool { return true },
	}, adminPath: "administration"}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/email?saved=1", nil)
	response := httptest.NewRecorder()
	server.adminEmailPage(response, request, storage.Admin{Username: "steward"})
	page := response.Body.String()
	for _, expected := range []string{"mail.example.test", "value=\"465\"", "sender@example.test", "Email settings were saved", "Clear the stored SMTP password"} {
		if !strings.Contains(page, expected) {
			t.Errorf("email page omitted %q", expected)
		}
	}
	if strings.Contains(page, `name="smtp.password" type="password" value=`) {
		t.Fatal("email page prefilled the SMTP password")
	}
}

func TestAdminEmailFormPersistsSMTPFieldsAndSecretSeparately(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(context.Background(), admin, "email-form-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	var secret string
	handler := New(Options{
		Store: store, AdminPath: "administration",
		SaveServerSettings: func(values map[string]any) error { settings = values; return nil },
		SaveSMTPPassword: func(value *string) error {
			if value != nil {
				secret = *value
			}
			return nil
		},
	})
	csrf := signedTestCSRF(handler, "email-form-csrf")
	form := url.Values{
		"csrf_token": {csrf}, "smtp.host": {"relay.example.test"}, "smtp.port": {"465"},
		"smtp.username": {"operator"}, "smtp.tls": {"auto"}, "smtp.password": {"secret-value"},
		"from.name": {"Casanon"}, "from.email": {"sender@example.test"},
	}
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/email", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "email-form-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || settings["notify.email.smtp_host"] != "relay.example.test" || settings["notify.email.smtp_port"] != int64(465) || settings["notify.email.smtp_username"] != "operator" || settings["notify.email.smtp_tls"] != "auto" || settings["notify.email.from_name"] != "Casanon" || settings["notify.email.from_email"] != "sender@example.test" || secret != "secret-value" {
		t.Fatalf("email form = %d %s; settings=%#v secret=%q", response.Code, response.Body.String(), settings, secret)
	}
}

func TestEmailTemplateValidationRejectsBlockingFailures(t *testing.T) {
	for _, test := range []struct {
		name    string
		content string
		want    string
	}{
		{name: "unknown variable", content: "Subject: Hi\n---\n{foo}", want: "unknown variable: {foo}. did you mean {fqdn}?"},
		{name: "required recipient", content: "Subject: Hi\n---\nWelcome {app_name}", want: "account emails must include {recipient_email}"},
		{name: "empty subject", content: "Subject: \n---\nBody", want: "subject cannot be empty"},
		{name: "empty body", content: "Subject: Hi\n---\n \n", want: "body cannot be empty"},
		{name: "invalid syntax", content: "Subject: Hi\n---\nBroken {variable", want: "invalid template syntax at line 3"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := validateEmailTemplate("user_welcome", test.content)
			if err == nil || err.Error() != test.want {
				t.Fatalf("validateEmailTemplate() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestEmailTemplateAdminAPILifecycleAndPreview(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	configDir := t.TempDir()
	handler := New(Options{Store: store, AdminPath: "administration", ConfigDir: configDir, FQDN: "example.test"})
	api := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	response := api(http.MethodGet, "/api/v1/server/administration/email/templates", "")
	if response.Code != http.StatusOK || strings.Count(response.Body.String(), `"name":`) != 37 || !strings.Contains(response.Body.String(), `"name":"maintenance_entered"`) || !strings.Contains(response.Body.String(), `"name":"self_healing_exhausted"`) || !strings.Contains(response.Body.String(), `"name":"maintenance_recovered"`) {
		t.Fatalf("template inventory = %d %s", response.Code, response.Body.String())
	}
	response = api(http.MethodPut, "/api/v1/server/administration/email/templates/user_welcome", `{"subject":"Welcome {app_name}","body":"To: {recipient_email}\nHello {recipient_username}.\n{app_url}"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"custom"`) {
		t.Fatalf("template PUT = %d %s", response.Code, response.Body.String())
	}
	path := filepath.Join(configDir, "template", "email", "user_welcome.txt")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("custom template file = %#v, %v", info, err)
	}
	response = api(http.MethodPost, "/api/v1/server/administration/email/templates/user_welcome/preview", `{"subject":"Hello {recipient_username}","body":"To: {recipient_email}\nAt {app_url}"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Hello sampleuser") || !strings.Contains(response.Body.String(), "user@example.test") {
		t.Fatalf("template preview = %d %s", response.Code, response.Body.String())
	}
	response = api(http.MethodPost, "/api/v1/server/administration/email/templates/user_welcome/reset", `{}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"default"`) {
		t.Fatalf("template reset = %d %s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("custom template remains after reset: %v", err)
	}
}

func TestEmailTemplateTestUsesSampleDataAndAudits(t *testing.T) {
	store, _, token := emailAdminFixture(t)
	sentSubject := ""
	sentBody := ""
	handler := New(Options{
		Store: store, AdminPath: "administration", ConfigDir: t.TempDir(), EmailAvailable: func() bool { return true },
		SendTemplateTestEmail: func(_ context.Context, recipient, subject, body string) error {
			if recipient != "recipient@example.test" {
				t.Fatalf("test recipient = %q", recipient)
			}
			sentSubject, sentBody = subject, body
			return nil
		},
	})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/email/templates/test/test", strings.NewReader(`{"to":"recipient@example.test","subject":"Hello {app_name}","body":"To: {recipient_email}"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || sentSubject != "[TEST] Hello Casanon" || sentBody != "To: user@example.test" || !strings.Contains(response.Body.String(), `"template":"test"`) {
		t.Fatalf("template test send = %d %s; subject=%q body=%q", response.Code, response.Body.String(), sentSubject, sentBody)
	}
}

func TestAdminEmailTemplateResetRequiresTypedName(t *testing.T) {
	store, admin, token := emailAdminFixture(t)
	configDir := t.TempDir()
	if err := store.CreateSession(context.Background(), admin, "email-template-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration", ConfigDir: configDir})
	csrf := signedTestCSRF(handler, "email-template-csrf")
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/email/templates/user_welcome", strings.NewReader(`{"subject":"Welcome {app_name}","body":"To: {recipient_email}\nHello {recipient_username}"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("create custom template = %d %s", response.Code, response.Body.String())
	}
	page := httptest.NewRequest(http.MethodGet, "/server/administration/email/templates/user_welcome", nil)
	page.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "email-template-session"})
	page.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="confirm"`) || !strings.Contains(pageResponse.Body.String(), "Type user_welcome to confirm") {
		t.Fatalf("template editor reset form = %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	reset := func(confirm string) *httptest.ResponseRecorder {
		body := "csrf_token=" + csrf + "&confirm=" + url.QueryEscape(confirm)
		request := sameOriginTestRequest(http.MethodPost, "/server/administration/email/templates/user_welcome/reset", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "email-template-session"})
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if denied := reset("wrong"); denied.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reset without typed name = %d %s", denied.Code, denied.Body.String())
	}
	if accepted := reset("user_welcome"); accepted.Code != http.StatusSeeOther {
		t.Fatalf("reset with typed name = %d %s", accepted.Code, accepted.Body.String())
	}
	if _, err := os.Stat(filepath.Join(configDir, "template", "email", "user_welcome.txt")); !os.IsNotExist(err) {
		t.Fatalf("custom template remains after reset: %v", err)
	}
}
