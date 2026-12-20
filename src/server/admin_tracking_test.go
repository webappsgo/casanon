package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestValidateTrackingSettings(t *testing.T) {
	tests := []struct {
		name     string
		settings trackingPageSettings
		wantErr  bool
	}{
		{name: "disabled", settings: trackingPageSettings{Type: "none"}},
		{name: "google ga4", settings: trackingPageSettings{Type: "google", ID: "G-AB12CD34"}},
		{name: "google legacy", settings: trackingPageSettings{Type: "google", ID: "UA-123456-1"}},
		{name: "matomo", settings: trackingPageSettings{Type: "matomo", ID: "12", URL: "https://analytics.example.test"}},
		{name: "optional plausible url", settings: trackingPageSettings{Type: "plausible", ID: "example.test"}},
		{name: "umami", settings: trackingPageSettings{Type: "umami", ID: "01234567-89ab-cdef-0123-456789abcdef", URL: "https://analytics.example.test"}},
		{name: "unknown provider", settings: trackingPageSettings{Type: "custom"}, wantErr: true},
		{name: "invalid google id", settings: trackingPageSettings{Type: "google", ID: "G-<script>"}, wantErr: true},
		{name: "non integer matomo id", settings: trackingPageSettings{Type: "matomo", ID: "site", URL: "https://analytics.example.test"}, wantErr: true},
		{name: "missing required url", settings: trackingPageSettings{Type: "umami", ID: "01234567-89ab-cdef-0123-456789abcdef"}, wantErr: true},
		{name: "invalid plausible domain", settings: trackingPageSettings{Type: "plausible", ID: "https://example.test"}, wantErr: true},
		{name: "url on unused provider", settings: trackingPageSettings{Type: "google", ID: "G-AB12CD34", URL: "https://analytics.example.test"}, wantErr: true},
		{name: "insecure url", settings: trackingPageSettings{Type: "matomo", ID: "1", URL: "http://analytics.example.test"}, wantErr: true},
		{name: "url credentials", settings: trackingPageSettings{Type: "matomo", ID: "1", URL: "https://user:password@analytics.example.test"}, wantErr: true},
		{name: "url query", settings: trackingPageSettings{Type: "matomo", ID: "1", URL: "https://analytics.example.test/?token=x"}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateTrackingSettings(test.settings)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateTrackingSettings() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestTrackingPageSavesSettingsAndEscapesPreview(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(context.Background(), admin, "tracking-page-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"tracking.type": "fathom", "tracking.id": `"><script>alert(1)</script>`, "tracking.url": "https://analytics.example.test"}
	saved := map[string]any(nil)
	server := New(Options{
		Store: store, AdminPath: "administration", ServerSettings: settings,
		SaveServerSettings: func(values map[string]any) error {
			saved = values
			for key, value := range values {
				settings[key] = value
			}
			return nil
		},
	})
	page := httptest.NewRecorder()
	pageRequest := adminRequest(http.MethodGet, "/server/administration/tracking", nil, "tracking-page-session", "")
	server.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Analytics tracking") || !strings.Contains(page.Body.String(), `name="site_id"`) {
		t.Fatalf("tracking page status = %d: %s", page.Code, page.Body.String())
	}
	if strings.Contains(page.Body.String(), `<script>alert(1)</script>`) || !strings.Contains(page.Body.String(), `&lt;script&gt;`) {
		t.Fatalf("tracking preview was not escaped: %s", page.Body.String())
	}

	form := url.Values{"csrf_token": {"unused"}, "type": {"matomo"}, "site_id": {"12"}, "url": {"https://analytics.example.test"}}
	save := httptest.NewRecorder()
	saveRequest := adminRequest(http.MethodPost, "/server/administration/tracking", strings.NewReader(form.Encode()), "tracking-page-session", "")
	server.ServeHTTP(save, saveRequest)
	if save.Code != http.StatusSeeOther || saved["tracking.type"] != "matomo" || saved["tracking.id"] != "12" || saved["tracking.url"] != "https://analytics.example.test" {
		t.Fatalf("tracking save status = %d; saved settings = %#v; body = %s", save.Code, saved, save.Body.String())
	}
}

func TestTrackingPageRejectsInvalidAndCrossOriginSettings(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(context.Background(), admin, "tracking-reject-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	saved := false
	server := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(map[string]any) error { saved = true; return nil }})
	form := url.Values{"csrf_token": {"unused"}, "type": {"google"}, "site_id": {"invalid"}}
	request := adminRequest(http.MethodPost, "/server/administration/tracking", strings.NewReader(form.Encode()), "tracking-reject-session", "")
	response := httptest.NewRecorder()
	server.adminTrackingPage(response, request)
	if response.Code != http.StatusUnprocessableEntity || saved {
		t.Fatalf("invalid tracking save = %d; saved=%t; body=%s", response.Code, saved, response.Body.String())
	}

	form = url.Values{"csrf_token": {"unused"}, "type": {"matomo"}, "site_id": {"1"}, "url": {"https://analytics.example.test"}}
	request = sameOriginTestRequest(http.MethodPost, "http://example.test/server/administration/tracking", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.example.test")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "tracking-reject-session"})
	response = httptest.NewRecorder()
	server.adminTrackingPage(response, request)
	if response.Code != http.StatusForbidden || saved {
		t.Fatalf("cross-origin tracking save = %d; saved=%t", response.Code, saved)
	}
}

func TestTrackingConnectionRejectsPrivateAndUnsafeDestinations(t *testing.T) {
	for _, target := range []string{
		"http://analytics.example.test",
		"https://localhost",
		"https://127.0.0.1",
		"https://192.168.1.10",
		"https://[::1]",
	} {
		if err := trackingTestConnection(context.Background(), target); err == nil {
			t.Errorf("trackingTestConnection(%q) unexpectedly succeeded", target)
		}
	}
	if !trackingTestIPAllowed(net.ParseIP("8.8.8.8")) {
		t.Fatal("public IPv4 address was rejected")
	}
	for _, address := range []string{"10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "192.0.2.1", "::1", "fc00::1", "fe80::1", "2001:db8::1"} {
		if trackingTestIPAllowed(net.ParseIP(address)) {
			t.Errorf("non-public address %q was allowed", address)
		}
	}
}

func TestTrackingTestActionUsesConfiguredSafeURL(t *testing.T) {
	store, admin, _ := emailAdminFixture(t)
	if err := store.CreateSession(context.Background(), admin, "tracking-test-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, AdminPath: "administration", ServerSettings: map[string]any{
		"tracking.type": "matomo", "tracking.id": "1", "tracking.url": "https://127.0.0.1",
	}})
	form := url.Values{"csrf_token": {"unused"}}
	response := httptest.NewRecorder()
	server.adminTrackingTestPage(response, adminRequest(http.MethodPost, "/server/administration/tracking/test", strings.NewReader(form.Encode()), "tracking-test-session", ""))
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "could not be reached safely") {
		t.Fatalf("private analytics test status = %d, body=%s", response.Code, response.Body.String())
	}
}
