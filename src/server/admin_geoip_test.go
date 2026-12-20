package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/geoip"
	"github.com/webappsgo/casanon/src/storage"
)

type geoIPTestScheduler struct {
	task  string
	calls int
}

func (s *geoIPTestScheduler) RunNow(_ context.Context, task string) error {
	s.task = task
	s.calls++
	return nil
}
func (*geoIPTestScheduler) CanDisable(string) bool                                     { return false }
func (*geoIPTestScheduler) UpdateSettings(context.Context, string, string, bool) error { return nil }

func geoIPAdminHandler(t *testing.T, options Options) (http.Handler, string) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	admin, err := store.CreateAdmin(ctx, "geoip-admin", "geoip@example.test", "unused-password-hash")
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
	options.Store = store
	return New(options), token
}

func TestAdminGeoIPAPIPatchPreservesOmittedFields(t *testing.T) {
	initial := geoip.Policy{DenyCountries: []string{"CN"}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow", ContentRestrictions: map[string][]string{}, Presets: map[string][]string{}}
	var saved map[string]any
	handler, token := geoIPAdminHandler(t, Options{GeoIPPolicy: func() geoip.Policy { return initial }, SaveServerSettings: func(values map[string]any) error { saved = values; return nil }})
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/geoip", strings.NewReader(`{"unknown_behavior":"block"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, body %s", response.Code, response.Body.String())
	}
	if len(saved) != 1 || saved["geoip.unknown_behavior"] != "block" {
		t.Fatalf("saved fields = %#v", saved)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/geoip", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"deny_countries":["CN"]`) || !strings.Contains(response.Body.String(), `"unknown_behavior":"block"`) {
		t.Fatalf("GET after PATCH = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminGeoIPAPIRejectsUnknownAndInvalidFields(t *testing.T) {
	handler, token := geoIPAdminHandler(t, Options{})
	for _, test := range []struct {
		body string
		want int
	}{{`{"unexpected":true}`, http.StatusBadRequest}, {`{"deny_countries":["USA"]}`, http.StatusUnprocessableEntity}} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/geoip", strings.NewReader(test.body))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("PATCH %s status = %d, want %d: %s", test.body, response.Code, test.want, response.Body.String())
		}
	}
}

func TestAdminGeoIPUpdateRunsSchedulerTask(t *testing.T) {
	scheduler := &geoIPTestScheduler{}
	handler, token := geoIPAdminHandler(t, Options{Scheduler: scheduler})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/geoip/update", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || scheduler.calls != 1 || scheduler.task != "geoip_update" {
		t.Fatalf("update response=%d task=%q calls=%d body=%s", response.Code, scheduler.task, scheduler.calls, response.Body.String())
	}
}

func TestAdminGeoIPPageAndUpdateForm(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "geoip-page-admin", "geoip-page@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "geoip-page-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	scheduler := &geoIPTestScheduler{}
	handler := New(Options{Store: store, Scheduler: scheduler, GeoIPPolicy: func() geoip.Policy {
		return geoip.Policy{DenyCountries: []string{}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow", ContentRestrictions: map[string][]string{}, Presets: map[string][]string{"reviewed": {"US"}}}
	}})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/geoip", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "geoip-page-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`) || !strings.Contains(response.Body.String(), `data-geoip-preset`) {
		t.Fatalf("GeoIP page = %d %s", response.Code, response.Body.String())
	}
	for _, field := range []string{"geoip-deny", "geoip-allow", "geoip-unknown", "geoip-tor", "geoip-restrictions", "geoip-presets", "geoip-preset-name", "geoip-preset-source"} {
		if !strings.Contains(response.Body.String(), `class="form-group"><label for="`+field+`"`) {
			t.Errorf("GeoIP field %q is missing its shared form-group wrapper", field)
		}
	}
	csrf := findCookie(t, response.Result().Cookies(), "csrf_token").Value
	form := "csrf_token=" + csrf
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/network/geoip/update", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "geoip-page-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || scheduler.calls != 1 || scheduler.task != "geoip_update" {
		t.Fatalf("GeoIP update form = %d task=%q calls=%d body=%s", response.Code, scheduler.task, scheduler.calls, response.Body.String())
	}
}

func TestAdminGeoIPPageSavesPolicyAndRejectsInvalidForms(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "geoip-save-admin", "geoip-save@example.test")
	if err := store.CreateSession(ctx, admin, "geoip-save-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{Store: store, SaveServerSettings: func(values map[string]any) error { saved = values; return nil }})
	csrf := signedTestCSRF(handler, "geoip-save-csrf")
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/network/geoip", strings.NewReader("csrf_token="+csrf+"&deny_countries=us%2Cca&allow_countries=gb&unknown_behavior=block&tor_behavior=allow&content_restrictions=%7B%7D&presets=reviewed%3A+us%2Cca"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "geoip-save-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "saved=1") {
		t.Fatalf("GeoIP policy save = %d, Location=%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if saved["geoip.unknown_behavior"] != "block" || saved["geoip.deny_countries"] == nil || saved["geoip.presets"] == nil {
		t.Fatalf("saved GeoIP policy = %#v", saved)
	}
	invalid := sameOriginTestRequest(http.MethodPost, "/server/administration/network/geoip", strings.NewReader("csrf_token="+csrf+"&deny_countries=USA&unknown_behavior=allow&tor_behavior=allow"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalid.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "geoip-save-session"})
	invalid.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, invalid)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "Check country codes, content restrictions, and preset names") {
		t.Fatalf("invalid GeoIP policy response = %d: %s", response.Code, response.Body.String())
	}
}
