package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/i2p"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminWebSecuritySettingsSuppressesClearnetContactsOnOverlays(t *testing.T) {
	handler := New(Options{
		ContactEnabled: true,
		ContactSettings: map[string]any{
			"contact.security.email": "security@example.test",
		},
		ServerSettings: map[string]any{
			"web.security.report_url": "https://github.com/webappsgo/casanon/security/advisories/new",
		},
		TorContactEmail: "onion-security@example.test",
		I2PEnabled:      true,
		I2PStatus: func() i2p.State {
			return i2p.State{Running: true, State: "running", Hostname: "site.b32.i2p"}
		},
	})
	torRequest := httptest.NewRequest(http.MethodGet, "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/server/administration/web/security", nil)
	torRequest = torRequest.WithContext(context.WithValue(torRequest.Context(), torHostContextKey, "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"))
	torContacts := handler.adminWebSecuritySettings(torRequest).Contact
	if strings.Contains(strings.Join(torContacts, "\n"), "github.com") || strings.Contains(strings.Join(torContacts, "\n"), "mailto:security@example.test") {
		t.Fatalf("Tor settings exposed clearnet contacts: %#v", torContacts)
	}
	if !containsString(torContacts, "mailto:onion-security@example.test") {
		t.Fatalf("Tor settings omitted the Tor contact email: %#v", torContacts)
	}
	i2pRequest := httptest.NewRequest(http.MethodGet, "http://site.b32.i2p/server/administration/web/security", nil)
	i2pContacts := handler.adminWebSecuritySettings(i2pRequest).Contact
	joinedI2P := strings.Join(i2pContacts, "\n")
	if strings.Contains(joinedI2P, "github.com") || strings.Contains(joinedI2P, "mailto:") || strings.Contains(joinedI2P, "mailto:security@example.test") {
		t.Fatalf("I2P settings exposed clearnet contacts: %#v", i2pContacts)
	}
}

func TestAdminWebSecurityPageAndAPIRoutes(t *testing.T) {
	t.Setenv("DOMAIN", "")
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "web-security-admin", "web-security@example.test")
	if err := store.CreateSession(ctx, admin, "web-security-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	saved := make(map[string]any)
	handler := New(Options{
		Store: store, AdminPath: "administration", ProjectName: "casanon", ProjectOrg: "webappsgo",
		ContactEnabled: true,
		ContactSettings: map[string]any{
			"contact.security.email":  "security@example.test",
			"web.security.keyservers": []string{"keys.openpgp.org"},
		},
		ServerSettings: map[string]any{"web.security.report_url": "https://github.com/webappsgo/casanon/security/advisories/new"},
		SaveServerSettings: func(values map[string]any) error {
			for key, value := range values {
				saved[key] = value
			}
			return nil
		},
	})
	page := httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/web/security", nil)
	page.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "web-security-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, page)
	if response.Code != http.StatusOK {
		t.Fatalf("security settings page = %d: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{"security.txt settings", `action="/server/administration/web/security"`, "keyservers", "Expires", "security@example.test"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("security settings page missing %q", want)
		}
	}

	apiRequest := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "http://example.test"+path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, request)
		return result
	}
	response = apiRequest(http.MethodGet, "/api/v1/server/administration/web/security", "")
	if response.Code != http.StatusOK {
		t.Fatalf("security settings API GET = %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data adminWebSecuritySettings `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	generated := ""
	for _, contact := range envelope.Data.Contact {
		if strings.Contains(contact, "/server/contact") {
			generated = contact
		}
	}
	if generated == "" {
		t.Fatalf("security contacts omitted generated report form: %#v", envelope.Data.Contact)
	}
	patch := `{"contact":["https://reports.example.test/security",` + `"` + generated + `","mailto:new-security@example.test"],"expires":"2030-01-01T00:00:00Z","keyservers":["keys.openpgp.org"]}`
	response = apiRequest(http.MethodPatch, "/api/v1/server/administration/web/security", patch)
	if response.Code != http.StatusOK {
		t.Fatalf("security settings API PATCH = %d: %s", response.Code, response.Body.String())
	}
	if saved["web.security.report_url"] != "https://reports.example.test/security" || saved["contact.security.email"] != "new-security@example.test" || saved["web.security.expires"] != "2030-01-01T00:00:00Z" {
		t.Fatalf("security settings saved = %#v", saved)
	}
	response = apiRequest(http.MethodPatch, "/api/v1/server/administration/web/security", `{"contact":["mailto:"]}`)
	if response.Code != http.StatusOK || saved["contact.security.email"] != "" {
		t.Fatalf("empty mailto contact did not clear the email: status=%d saved=%#v body=%s", response.Code, saved, response.Body.String())
	}
	response = apiRequest(http.MethodPatch, "/api/v1/server/administration/web/security", `{"contact":["javascript:alert(1)"]}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid security contact status = %d: %s", response.Code, response.Body.String())
	}
	response = apiRequest(http.MethodGet, "/api/v1/server/administration/web/security/preview", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "https://reports.example.test/security") {
		t.Fatalf("security preview API = %d: %s", response.Code, response.Body.String())
	}
	public := httptest.NewRequest(http.MethodGet, "http://example.test/.well-known/security.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, public)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "mailto:new-security@example.test") || !strings.Contains(response.Body.String(), "Expires: 2030-01-01T00:00:00Z") {
		t.Fatalf("generated security.txt = %d: %s", response.Code, response.Body.String())
	}
	csrf := signedTestCSRF(handler, "web-security-csrf")
	form := sameOriginTestRequest(http.MethodPost, "/server/administration/web/security", strings.NewReader("csrf_token="+csrf+"&report_url=https%3A%2F%2Fforms.example.test%2Fsecurity&security_email=security%40forms.example.test&keyservers=keys.openpgp.org&expires=2031-01-01"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "web-security-session"})
	form.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, form)
	if response.Code != http.StatusSeeOther || saved["web.security.report_url"] != "https://forms.example.test/security" {
		t.Fatalf("security settings form POST = %d, saved=%#v: %s", response.Code, saved, response.Body.String())
	}
	csrf = signedTestCSRF(handler, "web-security-clear-csrf")
	form = sameOriginTestRequest(http.MethodPost, "/server/administration/web/security", strings.NewReader("csrf_token="+csrf+"&report_url=https%3A%2F%2Fforms.example.test%2Fsecurity&security_email=&keyservers=keys.openpgp.org&expires=2031-01-01"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "web-security-session"})
	form.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, form)
	if response.Code != http.StatusSeeOther || saved["contact.security.email"] != "" {
		t.Fatalf("empty security email did not clear the mail contact: status=%d saved=%#v body=%s", response.Code, saved, response.Body.String())
	}
}
