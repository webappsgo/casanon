package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func TestURLDetectionCheckboxCanBeCleared(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Form = url.Values{"url_detection.learning": {"false"}}
	if checkboxSubmitted(request, "url_detection.learning", true) {
		t.Fatal("explicit false checkbox value kept the current true value")
	}
}

func TestLearnedOriginRefreshesSchemeAndObservation(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	old := time.Now().UTC().Add(-2 * time.Minute)
	if err := store.SaveLearnedOrigin(ctx, "service.example.com", "http", old); err != nil {
		t.Fatal(err)
	}
	state := newURLResolverState(map[string]any{"url_detection.learning": true, "url_detection.live_reload": true}, store, "production", "casanon", "127.0.0.1:8080", false)
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:50000"
	request.Header.Set("X-Forwarded-Host", "service.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	trust := newProxyTrust(nil, "127.0.0.1:8080")
	request = request.WithContext(context.WithValue(request.Context(), proxyTrustContextKey, trust))
	state.observeTrustedRequest(request)
	origins, err := store.ListLearnedOrigins(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(origins) != 1 || origins[0].Scheme != "https" || !origins[0].ObservedAt.After(old) {
		t.Fatalf("learned origin was not refreshed: %#v", origins)
	}
}

func TestTrustedForwardedHeaderPriorityAndPrefix(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.Header.Set("X-Forwarded-Host", "public.example:8443")
	request.Header.Set("X-Real-Host", "other.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Url-Scheme", "http")
	request.Header.Set("X-Forwarded-Prefix", "/gateway")
	if got := trustedForwardedHost(request); got != "public.example:8443" {
		t.Fatalf("trusted host = %q", got)
	}
	if got := trustedForwardedScheme(request); got != "https" {
		t.Fatalf("trusted scheme = %q", got)
	}
	if got := trustedForwardedPrefix(request); got != "/gateway" {
		t.Fatalf("trusted prefix = %q", got)
	}
}

func TestURLLearningCanPersistWithoutLiveReload(t *testing.T) {
	state := newURLResolverState(map[string]any{
		"url_detection.learning":    true,
		"url_detection.min_samples": 1,
		"url_detection.live_reload": false,
	}, nil, "production", "casanon", "127.0.0.1:8080", false)
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:50000"
	request.Header.Set("X-Forwarded-Host", "service.example.com:8443")
	request.Header.Set("X-Forwarded-Proto", "https")
	trust := newProxyTrust(nil, "127.0.0.1:8080")
	ctx := context.WithValue(request.Context(), proxyTrustContextKey, trust)
	request = request.WithContext(ctx)
	state.observeTrustedRequest(request)
	if _, ok := state.persisted["service.example.com:8443"]; !ok {
		t.Fatal("qualified host was not retained as persisted learning")
	}
	if _, ok := state.learned["service.example.com:8443"]; ok {
		t.Fatal("live_reload=false applied a new host to active resolver state")
	}
	if len(state.candidates["service.example.com"]) != 1 {
		t.Fatal("sample was not recorded")
	}
}

func TestURLDetectionSettingsAPIContract(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	admin := createInviteAPITestAdmin(t, store, "url-admin", "url-admin@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	initial := map[string]any{
		"url_detection.learning":      true,
		"url_detection.min_samples":   3,
		"url_detection.sample_window": "5m",
		"url_detection.log_changes":   true,
		"url_detection.live_reload":   true,
		"server.public_origin":        "",
		"server.baseurl":              "/gateway",
	}
	var saved map[string]any
	handler := New(Options{Store: store, AdminPath: "administration", ServerSettings: initial, SaveServerSettings: func(values map[string]any) error {
		saved = make(map[string]any, len(values))
		for key, value := range values {
			saved[key] = value
		}
		return nil
	}})
	path := "/api/v1/server/administration/url/settings"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"detected_domains"`) || !strings.Contains(response.Body.String(), `"inferred_wildcard"`) || strings.Contains(response.Body.String(), `"baseurl"`) {
		t.Fatalf("URL settings GET = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"url_detection":{"learning":false},"server":{"public_origin":"https://public.example.com"}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || saved["url_detection.learning"] != false || saved["server.public_origin"] != "https://public.example.com" || len(saved) != 2 || !strings.Contains(response.Body.String(), `"sample_window":"5m"`) {
		t.Fatalf("URL settings PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}

	for _, test := range []struct {
		name string
		body string
		code int
		key  string
	}{
		{name: "readonly field", body: `{"detected_domains":[]}`, code: http.StatusBadRequest},
		{name: "invalid duration", body: `{"url_detection":{"sample_window":"0s"}}`, code: http.StatusUnprocessableEntity, key: "url_detection.sample_window"},
		{name: "invalid public origin", body: `{"server":{"public_origin":"http://public.example.com"}}`, code: http.StatusUnprocessableEntity, key: "server.public_origin"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.code || test.key != "" && !strings.Contains(response.Body.String(), test.key) {
				t.Fatalf("URL settings %s = %d %s", test.name, response.Code, response.Body.String())
			}
		})
	}
}

func TestURLDetectionAdminPageShowsResolvedHTTPNoticeAndExplicitFalseControls(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	admin := createInviteAPITestAdmin(t, store, "url-page-admin", "url-page-admin@example.test")
	if err := store.CreateSession(ctx, admin, "url-page-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration", ServerSettings: map[string]any{"server.baseurl": "/gateway"}})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/url", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "url-page-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, expected := range []string{"URL Detection", "Links are built as http:", `action="/gateway/server/administration/url"`, `name="url_detection.learning" value="false"`, `name="url_detection.log_changes" value="false"`, `name="url_detection.live_reload" value="false"`, `name="csrf_token"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("URL detection page missing %q: %d %s", expected, response.Code, response.Body.String())
		}
	}
}
