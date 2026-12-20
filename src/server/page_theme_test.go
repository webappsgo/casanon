package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sharedtheme "github.com/webappsgo/casanon/src/common/theme"
)

func TestPageShellThemeColorMetadataTracksThemePreference(t *testing.T) {
	for _, test := range []struct {
		name      string
		theme     string
		want      []string
		forbidden []string
	}{
		{name: "dark", theme: "theme-dark", want: []string{`content="#282a36"`}, forbidden: []string{`media="(prefers-color-scheme: light)"`}},
		{name: "light", theme: "theme-light", want: []string{`content="#ffffff"`}, forbidden: []string{`media="(prefers-color-scheme: dark)"`}},
		{name: "auto", theme: "theme-auto", want: []string{`content="#282a36" media="(prefers-color-scheme: dark)"`, `content="#ffffff" media="(prefers-color-scheme: light)"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			public := renderPageTemplate(t, test.theme)
			admin := renderAdminTemplate(t, test.theme)
			for _, fragment := range test.want {
				if !strings.Contains(public, fragment) || !strings.Contains(admin, fragment) {
					t.Errorf("theme %s metadata missing %q in public or admin shell", test.name, fragment)
				}
			}
			for _, fragment := range test.forbidden {
				if strings.Contains(public, fragment) || strings.Contains(admin, fragment) {
					t.Errorf("theme %s metadata unexpectedly contains %q", test.name, fragment)
				}
			}
		})
	}
}

func TestLoginPageUsesSharedFormGroups(t *testing.T) {
	page := renderPageTemplateWithPage(t, "theme-dark", PublicPage{Kind: "login", Title: "Sign in", Description: "Admin sign in"})
	for _, field := range []string{"login-username", "login-password", "login-server-token"} {
		if !strings.Contains(page, `<div class="form-group"><label for="`+field+`"`) {
			t.Errorf("login field %q is missing its shared form-group wrapper", field)
		}
	}
}

func TestOverlayPublicPagesDoNotLinkToClearnetSources(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
	}{
		{name: "Tor", url: "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/"},
		{name: "I2P", url: "http://canonical.b32.i2p/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.url, nil)
			if test.name == "Tor" {
				request = request.WithContext(context.WithValue(request.Context(), torHostContextKey, "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"))
			}
			page := PublicPage{
				Title: "Security", Description: "Security reporting.",
				Sections: []PublicSection{{Title: "Links", Items: []PublicItem{{Title: "Source code", Href: "https://github.com/webappsgo/casanon"}}}},
			}
			response := httptest.NewRecorder()
			RenderPublicPageStatus(response, request, page, "csrf", http.StatusOK)
			body := response.Body.String()
			if strings.Contains(body, `href="https://github.com/webappsgo/casanon"`) || strings.Contains(body, `Made with</a>`) {
				t.Fatalf("%s page links to a clearnet source: %s", test.name, body)
			}
			if !strings.Contains(body, "Made with ❤️") || !strings.Contains(body, "Source code") {
				t.Fatalf("%s page omitted plain-text branding or source label: %s", test.name, body)
			}
		})
	}
}

func renderPageTemplate(t *testing.T, themeMode string) string {
	t.Helper()
	return renderPageTemplateWithPage(t, themeMode, PublicPage{Title: "Home", Description: "Gateway home"})
}

func renderPageTemplateWithPage(t *testing.T, themeMode string, page PublicPage) string {
	t.Helper()
	var output strings.Builder
	err := publicPageTemplate.Execute(&output, publicPageView{
		Page:            page,
		Theme:           themeMode,
		DarkThemeColor:  sharedtheme.ThemePaletteDark.Background,
		LightThemeColor: sharedtheme.ThemePaletteLight.Background,
	})
	if err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func renderAdminTemplate(t *testing.T, themeMode string) string {
	t.Helper()
	var output strings.Builder
	err := adminPageTemplate.Execute(&output, adminPageView{
		ThemeClass:      themeMode,
		DarkThemeColor:  sharedtheme.ThemePaletteDark.Background,
		LightThemeColor: sharedtheme.ThemePaletteLight.Background,
	})
	if err != nil {
		t.Fatal(err)
	}
	return output.String()
}
