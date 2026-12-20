package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminRateLimitPageAndAPIUpdateSettings(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "ratelimit-admin", "ratelimit@example.test")
	if err := store.CreateSession(ctx, admin, "ratelimit-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{Store: store, SaveServerSettings: func(values map[string]any) error {
		saved = values
		return nil
	}})
	csrf := signedTestCSRF(handler, "ratelimit-csrf")
	page := httptest.NewRequest(http.MethodGet, "/server/administration/security/ratelimit", nil)
	page.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "ratelimit-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Global burst ceiling") {
		t.Fatalf("rate-limit page = %d: %s", response.Code, response.Body.String())
	}
	form := sameOriginTestRequest(http.MethodPost, "/server/administration/security/ratelimit", strings.NewReader("csrf_token="+csrf+"&limit.read.requests=240&limit.read.window=120"))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "ratelimit-session"})
	form.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, form)
	if response.Code != http.StatusSeeOther || saved["limit.read.requests"] != 240 || saved["limit.read.window"] != 120 {
		t.Fatalf("rate-limit form save = %d, saved=%#v: %s", response.Code, saved, response.Body.String())
	}
	api := func(method, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/api/v1/server/administration/security/ratelimit", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	response = api(http.MethodGet, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"requests":240`) {
		t.Fatalf("rate-limit API GET = %d: %s", response.Code, response.Body.String())
	}
	response = api(http.MethodPatch, `{"limit":{"read":{"requests":300}}}`)
	if response.Code != http.StatusOK || saved["limit.read.requests"] != 300 {
		t.Fatalf("rate-limit API PATCH = %d, saved=%#v: %s", response.Code, saved, response.Body.String())
	}
	response = api(http.MethodPatch, `{"limit":{"read":{"unknown":1}}}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown rate-limit setting status = %d: %s", response.Code, response.Body.String())
	}
}

func TestParseRateLimitValuesAcceptsBoundedIntegerFields(t *testing.T) {
	values, err := parseRateLimitValues(map[string][]string{
		"limit.read.requests":                 {"240"},
		"limit.read.window":                   {"120"},
		"limit.auth_failures.prefix_requests": {"30"},
		"limit.auth_failures.global_requests": {"2000"},
	}, false)
	if err != nil {
		t.Fatalf("parseRateLimitValues(): %v", err)
	}
	if values["limit.read.requests"] != 240 || values["limit.read.window"] != 120 || values["limit.auth_failures.prefix_requests"] != 30 || values["limit.auth_failures.global_requests"] != 2000 {
		t.Fatalf("parsed rate-limit settings = %#v", values)
	}
}

func TestParseRateLimitValuesRejectsUnknownAndOutOfRangeFields(t *testing.T) {
	for _, test := range []struct {
		name  string
		input map[string][]string
		want  error
	}{
		{name: "unknown", input: map[string][]string{"limit.read.enabled": {"true"}}, want: errUnknownRateLimitField},
		{name: "non integer", input: map[string][]string{"limit.read.requests": {"1.5"}}},
		{name: "zero count", input: map[string][]string{"limit.read.requests": {"0"}}},
		{name: "too large count", input: map[string][]string{"limit.read.requests": {"1000001"}}},
		{name: "too long window", input: map[string][]string{"limit.read.window": {"86401"}}},
		{name: "multiple values", input: map[string][]string{"limit.read.requests": {"1", "2"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseRateLimitValues(test.input, false)
			if err == nil {
				t.Fatal("parseRateLimitValues() succeeded for invalid input")
			}
			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestRateLimitJSONValuesRejectFractionsAndUnknownFields(t *testing.T) {
	for _, input := range []map[string]any{
		{"limit": map[string]any{"read": map[string]any{"requests": 1.5}}},
		{"limit": map[string]any{"read": map[string]any{"enabled": true}}},
	} {
		if _, err := parseRateLimitValuesJSON(flattenSettings(input)); err == nil {
			t.Fatalf("parseRateLimitValuesJSON(%#v) succeeded", input)
		}
	}
	values, err := parseRateLimitValuesJSON(flattenSettings(map[string]any{"limit": map[string]any{"read": map[string]any{"requests": 255}}}))
	if err != nil || values["limit.read.requests"] != 255 {
		t.Fatalf("valid nested patch = %#v, %v", values, err)
	}
}

func TestRateLimitWindowDescriptionUsesSeconds(t *testing.T) {
	label, _, isWindow := rateLimitFieldDescription("limit.read.window")
	if label != "Read window (seconds)" || !isWindow {
		t.Fatalf("window description = %q, window=%t", label, isWindow)
	}
}

func TestRateLimitWindowDisplayIncludesHumanDuration(t *testing.T) {
	if got := rateLimitWindowDisplay(60); got != "60 seconds (1 minute)" {
		t.Fatalf("rateLimitWindowDisplay(60) = %q", got)
	}
}
