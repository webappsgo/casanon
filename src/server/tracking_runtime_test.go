package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func analyticsConsentCookie(t *testing.T, server *Server) string {
	t.Helper()
	value, err := json.Marshal(consentState{Essential: true, Analytics: true, PolicyVersion: server.consentPolicyVersion()})
	if err != nil {
		t.Fatal(err)
	}
	return url.PathEscape(string(value))
}

func TestTrackerForGeneratesProviderTagsAndExternalBodies(t *testing.T) {
	tests := []struct {
		name    string
		config  trackingConfig
		tag     string
		bodyHas string
	}{
		{"google", trackingConfig{Type: "google", ID: "G-ABC123"}, "googletagmanager.com/gtag/js?id=G-ABC123", "gtag('config',\"G-ABC123\")"},
		{"matomo", trackingConfig{Type: "matomo", ID: "1", URL: "https://stats.example.test"}, "/server/tracking.js", "stats.example.test/matomo.js"},
		{"owa", trackingConfig{Type: "owa", ID: "site", URL: "https://stats.example.test"}, "/server/tracking.js", "owa.tracker-combined-min.js"},
		{"fathom", trackingConfig{Type: "fathom", ID: "ABCDEFGH"}, "cdn.usefathom.com/script.js", ""},
		{"plausible", trackingConfig{Type: "plausible", ID: "example.test"}, "plausible.io/js/script.js", ""},
		{"umami", trackingConfig{Type: "umami", ID: "12345678-abcd-1234-abcd-1234567890ab", URL: "https://stats.example.test"}, "stats.example.test/script.js", ""},
		{"simple", trackingConfig{Type: "simple"}, "scripts.simpleanalyticscdn.com/latest.js", ""},
		{"cloudflare", trackingConfig{Type: "cloudflare", ID: "token"}, `"token": "token"`, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			markup, ok := trackerFor(test.config)
			rendered := string(trackingTags(test.config)) + markup.body
			if !ok || !strings.Contains(rendered, test.tag) {
				t.Fatalf("provider tags = %q, configured=%t", markup.tags, ok)
			}
			if test.bodyHas != "" && !strings.Contains(markup.body, test.bodyHas) {
				t.Fatalf("provider body %q does not contain %q", markup.body, test.bodyHas)
			}
			if strings.Contains(markup.tags, "<script>") {
				t.Fatalf("provider generated inline script: %q", markup.tags)
			}
		})
	}
}

func TestTrackingScriptRequiresConsentAndExcludesOverlays(t *testing.T) {
	server := New(Options{ServerSettings: map[string]any{"tracking.type": "matomo", "tracking.id": "1", "tracking.url": "https://stats.example.test"}})
	for _, test := range []struct {
		name   string
		host   string
		cookie string
		want   int
	}{
		{name: "no consent", host: "example.test", want: http.StatusNotFound},
		{name: "consent", host: "example.test", cookie: analyticsConsentCookie(t, server), want: http.StatusOK},
		{name: "i2p", host: "example.b32.i2p", cookie: analyticsConsentCookie(t, server), want: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/server/tracking.js", nil)
			if test.cookie != "" {
				request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: test.cookie})
			}
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("tracking.js status = %d, want %d", response.Code, test.want)
			}
			if test.want == http.StatusOK {
				if response.Header().Get("Cache-Control") != "no-cache" || response.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || !strings.Contains(response.Body.String(), "matomo.js") {
					t.Fatalf("tracking response headers/body = %#v %q", response.Header(), response.Body.String())
				}
			}
		})
	}
}

func TestTrackingMarkupConsentAndCSPSources(t *testing.T) {
	server := New(Options{ServerSettings: map[string]any{"tracking.type": "simple"}})
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	page := PublicPage{Title: "Home", Description: "Home", TrackingType: "simple"}
	response := httptest.NewRecorder()
	server.renderPublicPageStatus(response, request, page, http.StatusOK)
	if strings.Contains(response.Body.String(), "scripts.simpleanalyticscdn.com") {
		t.Fatal("tracking rendered without analytics consent")
	}
	consented := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	consented.AddCookie(&http.Cookie{Name: "cookie_consent", Value: analyticsConsentCookie(t, server)})
	consentedResponse := httptest.NewRecorder()
	server.renderPublicPageStatus(consentedResponse, consented, page, http.StatusOK)
	if !strings.Contains(consentedResponse.Body.String(), `src="https://scripts.simpleanalyticscdn.com/latest.js"`) || !strings.Contains(consentedResponse.Body.String(), "queue.simpleanalyticscdn.com/noscript.gif") || strings.Contains(consentedResponse.Body.String(), "<script>") {
		t.Fatal("consented Simple Analytics tags, noscript pixel, or CSP-safe script markup are missing")
	}

	secured := httptest.NewRecorder()
	server.securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(secured, request)
	policy := secured.Header().Get("Content-Security-Policy")
	if strings.Contains(policy, "unsafe-inline") || !strings.Contains(policy, "script-src 'self' https://scripts.simpleanalyticscdn.com") || !strings.Contains(policy, "https://queue.simpleanalyticscdn.com") {
		t.Fatalf("tracking CSP = %q", policy)
	}
}
