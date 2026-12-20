package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperatorBrandingContentRendersSanitizedLocalizedExtensions(t *testing.T) {
	handler := New(Options{
		Version:     "1.2.3",
		ProjectName: "Casanon",
		ProjectOrg:  "webappsgo",
		BuildDate:   "2026-12-16T12:00:00Z",
		ServerSettings: map[string]any{
			"branding.content.header.format": "html",
			"branding.content.header.body":   `<h1>Operator header</h1><script>alert(1)</script><a href="/server/contact">Contact</a>`,
			"branding.content.footer.format": "html",
			"branding.content.footer.body":   `<p>{project_name} {project_org} {project_version} {build_datetime}</p>`,
			"branding.content.about.format":  "md",
			"branding.content.about.body": map[string]any{
				"default": "## Default operator note",
				"fr":      "## Note de l’opérateur\n\n<script>alert(2)</script>",
			},
		},
	})
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{"<h3>Operator header</h3>", "Note de l’opérateur", "Casanon webappsgo 1.2.3", "December 16, 2026 at 12:00:00 UTC"} {
		if response.Code != http.StatusOK || !strings.Contains(body, expected) {
			t.Errorf("public page missing %q: status %d", expected, response.Code)
		}
	}
	if strings.Contains(body, "<script>alert(1)") || strings.Contains(body, "<script>alert(2)") || strings.Contains(body, `href="/server/contact"`) || strings.Contains(body, "<h1>Operator header") {
		t.Fatal("operator branding content retained executable markup, a contact link, or an extra h1")
	}
	if strings.Index(body, `class="branding-header-content"`) < strings.Index(body, `class="site-header-actions"`) {
		t.Fatal("operator header content rendered before the built-in header actions")
	}
	if strings.Index(body, "Casanon webappsgo 1.2.3") < strings.Index(body, `class="footer-onion"`) && strings.Contains(body, `class="footer-onion"`) {
		t.Fatal("operator footer content did not render before the built-in footer rows")
	}
}

func TestOperatorPrivacyAndTermsPlacement(t *testing.T) {
	handler := New(Options{ServerSettings: map[string]any{
		"branding.content.privacy.format": "html",
		"branding.content.privacy.body":   `<p>Operator privacy addition</p>`,
		"branding.content.terms.format":   "md",
		"branding.content.terms.body":     "# Operator terms",
	}})
	privacy := httptest.NewRecorder()
	handler.ServeHTTP(privacy, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	privacyBody := privacy.Body.String()
	rights := strings.Index(privacyBody, `id="your-rights"`)
	cookieControls := strings.Index(privacyBody, `id="cookie-preferences"`)
	addition := strings.Index(privacyBody, "Operator privacy addition")
	contact := strings.Index(privacyBody, `id="contact"`)
	if rights < 0 || cookieControls < rights || addition < cookieControls || contact < addition {
		t.Fatal("operator privacy extension must follow rights and cookie controls before contact")
	}

	terms := httptest.NewRecorder()
	handler.ServeHTTP(terms, httptest.NewRequest(http.MethodGet, "/server/terms", nil))
	if terms.Code != http.StatusOK || !strings.Contains(terms.Body.String(), "<h3>Operator terms</h3>") || strings.Contains(terms.Body.String(), "Governing law") {
		t.Fatalf("operator terms did not replace the built-in page: %d", terms.Code)
	}
}

func TestOperatorContentSourceRejectsInvalidFormatAndOversizedBody(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	for _, test := range []struct {
		name     string
		settings map[string]any
	}{
		{name: "unknown format", settings: map[string]any{"branding.content.about.format": "xml", "branding.content.about.body": "<p>unused</p>"}},
		{name: "oversized body", settings: map[string]any{"branding.content.about.body": strings.Repeat("x", maxOperatorPageBody+1)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := New(Options{ServerSettings: test.settings})
			if _, _, ok := server.operatorSource(request, "about"); ok {
				t.Fatal("operatorSource accepted invalid content")
			}
		})
	}
}

func TestPublicOperatorContentAPIs(t *testing.T) {
	handler := New(Options{Version: "1.2.3", ServerSettings: map[string]any{
		"branding.content.about.body":     "Operator about details",
		"branding.content.about.format":   "txt",
		"branding.content.terms.body":     "# Custom terms",
		"branding.content.terms.format":   "md",
		"branding.content.privacy.body":   "<p>Privacy note</p>",
		"branding.content.privacy.format": "html",
	}})
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/api/v1/server/about", want: `"text":"Operator about details"`},
		{path: "/api/v1/server/terms", want: `"markdown":"# Custom terms"`},
		{path: "/api/v1/server/privacy", want: `"extension":"\u003cp\u003ePrivacy note\u003c/p\u003e"`},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) {
			t.Errorf("GET %s = %d %s; want %s", test.path, response.Code, response.Body.String(), test.want)
		}
	}
}

func TestSEOVerificationTagsAreValidatedAndRendered(t *testing.T) {
	handler := New(Options{ServerSettings: map[string]any{
		"seo.verification.google":   "Abc_123",
		"seo.verification.bing":     "A1B2C3",
		"seo.verification.facebook": "invalid!",
		"seo.verification.custom": []any{
			map[string]any{"property": "fb:app_id", "content": "12345"},
			map[string]any{"name": "bad name", "content": "omitted"},
		},
	}})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	body := response.Body.String()
	for _, expected := range []string{`name="google-site-verification" content="Abc_123"`, `name="msvalidate.01" content="A1B2C3"`, `property="fb:app_id" content="12345"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("verification metadata missing %q", expected)
		}
	}
	if strings.Contains(body, "invalid!") || strings.Contains(body, "omitted") {
		t.Fatal("invalid verification data was rendered")
	}
}

func TestHomepageUsesDeclaredTitleOrBrandTaglineWithoutRepeatingBrand(t *testing.T) {
	for _, test := range []struct {
		name     string
		settings map[string]any
		want     string
	}{
		{name: "tagline", settings: map[string]any{"branding.title": "Casanon", "branding.tagline": "Private gateway"}, want: `<h1 class="page-title">Private gateway</h1>`},
		{name: "IDEA title", settings: map[string]any{"branding.title": "Casanon"}, want: `<h1 class="page-title">Gateway access</h1>`},
		{name: "brand-name tagline fallback", settings: map[string]any{"branding.title": "Casanon", "branding.tagline": "Casanon"}, want: `<h1 class="page-title">Accueil</h1>`},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := New(Options{ProjectName: "Casanon", ServerSettings: test.settings})
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Accept-Language", "fr")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("homepage title is missing %q", test.want)
			}
			if strings.Contains(response.Body.String(), `<h1 class="page-title">Casanon</h1>`) {
				t.Fatal("homepage title repeated the brand name")
			}
		})
	}
}
