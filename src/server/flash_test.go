package server

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func hasServerFlashRedirect(got, want string) bool {
	actual, err := url.Parse(got)
	if err != nil {
		return false
	}
	expected, err := url.Parse(want)
	if err != nil || actual.Path != expected.Path || actual.Fragment != serverFlashID {
		return false
	}
	query := actual.Query()
	if query.Get("flash") == "" {
		return false
	}
	query.Del("flash")
	return query.Encode() == expected.Query().Encode()
}

func TestServerFlashMiddlewareAddsSameCardRedirectFeedback(t *testing.T) {
	handler := serverFlashMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatal("redirect handler received a non-POST request")
		}
		http.Redirect(w, r, "/server/settings?tab=network", http.StatusSeeOther)
	}))
	request := httptest.NewRequest(http.MethodPost, "/server/settings", strings.NewReader("saved=1"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	if got, want := response.Header().Get("Location"), "/server/settings?flash=success&tab=network#server-flash"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

func TestServerFlashMiddlewareSkipsAJAXAndExternalRedirects(t *testing.T) {
	for _, test := range []struct {
		name     string
		request  func() *http.Request
		location string
	}{
		{name: "ajax", request: func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/server/settings", nil)
			r.Header.Set("X-Requested-With", "XMLHttpRequest")
			return r
		}, location: "/server/settings"},
		{name: "external redirect", request: func() *http.Request {
			return httptest.NewRequest(http.MethodPost, "/server/settings", nil)
		}, location: "https://example.test/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := serverFlashMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, test.location, http.StatusSeeOther)
			}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, test.request())
			if got := response.Header().Get("Location"); got != test.location {
				t.Fatalf("Location = %q, want unchanged %q", got, test.location)
			}
		})
	}
}

func TestServerFlashRendersLocalizedMessageInFirstCard(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/settings?flash=success", nil)
	request.Header.Set("Accept-Language", "es")
	markup := []byte(`<main><section class="section-card"><h2>Settings</h2><p>Form</p></section></main>`)
	got := string(attachServerFlash(markup, request))
	for _, fragment := range []string{`id="server-flash"`, `class="status-banner status-ok server-flash"`, `role="status"`, "La acción se completó correctamente.", `</h2><p id="server-flash"`} {
		if !strings.Contains(got, fragment) {
			t.Errorf("rendered flash missing %q: %s", fragment, got)
		}
	}
}

func TestServerFlashReusesExistingBannerAnchor(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/settings?flash=error", nil)
	markup := []byte(`<main><section class="section-card"><p class="status-banner status-warning" role="alert">Already rendered</p></section></main>`)
	got := string(attachServerFlash(markup, request))
	if strings.Count(got, `id="server-flash"`) != 1 || !strings.Contains(got, `Already rendered`) || !strings.Contains(got, `role="alert"`) || !strings.Contains(got, `tabindex="-1"`) {
		t.Fatalf("existing page feedback was duplicated or not anchored: %s", got)
	}
}

func TestAdminPageRendersFlashQuery(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/settings?flash=warning", nil)
	response := httptest.NewRecorder()
	RenderAdminPage(response, request, AdminPageData{Content: template.HTML(`<section class="section-card"><h2>Settings</h2></section>`)})
	if !strings.Contains(response.Body.String(), `id="server-flash"`) || !strings.Contains(response.Body.String(), "The action completed with a warning.") {
		t.Fatalf("admin page omitted server-rendered flash: %s", response.Body.String())
	}
}

func TestPublicPageRendersFlashQuery(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/?flash=info", nil)
	response := httptest.NewRecorder()
	RenderPublicPageStatus(response, request, PublicPage{
		Title:       "Home",
		Description: "Home page",
		Sections:    []PublicSection{{Title: "Settings"}},
	}, "", http.StatusOK)
	if !strings.Contains(response.Body.String(), `id="server-flash"`) || !strings.Contains(response.Body.String(), "The action is being processed.") {
		t.Fatalf("public page omitted server-rendered flash: %s", response.Body.String())
	}
}
