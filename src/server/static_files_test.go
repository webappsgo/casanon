package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSitemapIncludesConfiguredOpenGraphImagesAndRespectsLimit(t *testing.T) {
	t.Setenv("DOMAIN", "gateway.example.test")
	handler := New(Options{
		BuildDate: "2026-12-14T12:00:00Z",
		ServerSettings: map[string]any{
			"seo.sitemap.include_images": true,
			"seo.sitemap.max_urls":       1,
			"seo.og_image":               "https://images.example.test/og.png",
		},
	})
	request := httptest.NewRequest(http.MethodGet, "https://gateway.example.test/sitemap.xml", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("sitemap response = %d: %s", response.Code, body)
	}
	for _, expected := range []string{
		`xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"`,
		"<loc>https://gateway.example.test/</loc>",
		"<image:loc>https://images.example.test/og.png</image:loc>",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("sitemap missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "/server/") {
		t.Fatalf("sitemap exceeded its configured URL limit: %s", body)
	}
}
