package server

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicFeedsAreValidEmptySyndicationDocuments(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	handler := New(Options{BuildDate: "2026-12-15T00:00:00Z"})
	for _, test := range []struct {
		path        string
		contentType string
		root        string
	}{
		{path: "/feed.xml", contentType: "application/atom+xml; charset=utf-8", root: "feed"},
		{path: "/rss.xml", contentType: "application/rss+xml; charset=utf-8", root: "rss"},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://gateway.example.test"+test.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != test.contentType {
				t.Fatalf("feed response = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "public, max-age=300" || response.Header().Get("ETag") == "" || response.Header().Get("Last-Modified") == "" {
				t.Fatalf("feed cache headers are incomplete: %#v", response.Header())
			}
			var document struct {
				XMLName xml.Name
				Items   []xml.Name `xml:"entry"`
			}
			if err := xml.Unmarshal(response.Body.Bytes(), &document); err != nil {
				t.Fatalf("feed XML is invalid: %v", err)
			}
			if document.XMLName.Local != test.root {
				t.Fatalf("feed root = %q, want %q", document.XMLName.Local, test.root)
			}
			if strings.Contains(response.Body.String(), "<entry>") || strings.Contains(response.Body.String(), "<item>") {
				t.Fatalf("empty project feed included a public item: %s", response.Body.String())
			}
			conditional := httptest.NewRequest(http.MethodGet, "https://gateway.example.test"+test.path, nil)
			conditional.Header.Set("If-None-Match", response.Header().Get("ETag"))
			conditionalResponse := httptest.NewRecorder()
			handler.ServeHTTP(conditionalResponse, conditional)
			if conditionalResponse.Code != http.StatusNotModified {
				t.Fatalf("matching ETag status = %d, want 304", conditionalResponse.Code)
			}
		})
	}
}

func TestFeedETagMatcherSupportsListsAndWeakValidators(t *testing.T) {
	if !feedETagMatches([]string{`"other", W/"current"`}, `"current"`) {
		t.Fatal("weak ETag in a validator list did not match")
	}
	if feedETagMatches([]string{`"other"`}, `"current"`) {
		t.Fatal("unrelated ETag matched")
	}
}

func TestFeedTitleUsesBrandThenFeedOverride(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	for _, test := range []struct {
		name     string
		settings map[string]any
		want     string
	}{
		{name: "project name default", want: "Example"},
		{name: "brand title", settings: map[string]any{"branding.title": "Example Gateway"}, want: "Example Gateway"},
		{name: "feed title override", settings: map[string]any{"branding.title": "Example Gateway", "seo.feed.title": "Public updates"}, want: "Public updates"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := New(Options{ProjectName: "Example", ServerSettings: test.settings})
			request := httptest.NewRequest(http.MethodGet, "https://example.test/feed.xml", nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<title>"+test.want+"</title>") {
				t.Fatalf("feed response = %d %s", response.Code, response.Body.String())
			}
		})
	}
}
