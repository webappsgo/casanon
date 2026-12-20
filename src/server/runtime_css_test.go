package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuntimeCSSIncludesConfiguredToastDurationsAndAccentThemes(t *testing.T) {
	server := &Server{options: Options{
		Version:              "1.2.3",
		Commit:               "abcdef0",
		WebUIAccent:          "#ffb3d9",
		ToastDuration:        7,
		ToastWarningDuration: 11,
	}}
	body := server.runtimeCSS()
	for _, fragment := range []string{
		"--toast-duration: 7s",
		"--toast-duration-warning: 11s",
		":root, html.theme-dark",
		"html.theme-light",
		"html.theme-auto",
		"--color-primary-bg:",
		"--color-on-primary:",
	} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("runtime.css missing %q: %s", fragment, body)
		}
	}
	dark := contrastColor("#ffb3d9", "#282a36", true)
	light := contrastColor("#ffb3d9", "#ffffff", false)
	if got := contrastRatioRGB(dark, "#282a36"); got < 4.5 {
		t.Fatalf("dark accent contrast = %.2f, want at least 4.5", got)
	}
	if got := contrastRatioRGB(light, "#ffffff"); got < 4.5 {
		t.Fatalf("light accent contrast = %.2f, want at least 4.5", got)
	}
}

func TestRuntimeCSSHandlerUsesConfigurationHashAndETag(t *testing.T) {
	server := &Server{options: Options{Version: "1.2.3", Commit: "abcdef0", ToastDuration: 4, ToastWarningDuration: 8}}
	stamp := server.runtimeCSSAssetStamp()
	handler := New(server.options)
	request := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != `"`+stamp+`"` {
		t.Fatalf("runtime.css response = %d, ETag %q, want %q", response.Code, response.Header().Get("ETag"), stamp)
	}
	if response.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("unversioned runtime.css cache control = %q", response.Header().Get("Cache-Control"))
	}
	if !strings.Contains(response.Body.String(), "--toast-duration: 4s") {
		t.Fatalf("runtime.css response omitted current settings: %s", response.Body.String())
	}
	immutableRequest := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css?v="+stamp, nil)
	immutableResponse := httptest.NewRecorder()
	handler.ServeHTTP(immutableResponse, immutableRequest)
	if immutableResponse.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("versioned runtime.css cache control = %q", immutableResponse.Header().Get("Cache-Control"))
	}
	changed := &Server{options: Options{Version: "1.2.3", Commit: "abcdef0", ToastDuration: 5, ToastWarningDuration: 8}}
	if changed.runtimeCSSAssetStamp() == stamp {
		t.Fatal("runtime asset stamp did not change with its configuration")
	}
}

func TestRuntimeCSSIgnoresInvalidAccent(t *testing.T) {
	server := &Server{options: Options{WebUIAccent: "red", ToastDuration: 3, ToastWarningDuration: 5}}
	body := server.runtimeCSS()
	if strings.Contains(body, "--color-primary:") || strings.Contains(body, "red") {
		t.Fatalf("invalid accent was emitted into runtime.css: %s", body)
	}
}

func TestRuntimeCSSReadsCurrentSettings(t *testing.T) {
	accent, duration, warningDuration := "", 3, 5
	server := &Server{options: Options{RuntimeCSSSettings: func() (string, int, int) {
		return accent, duration, warningDuration
	}}}
	firstStamp := server.runtimeCSSAssetStamp()
	accent, duration, warningDuration = "#456789", 0, 12
	if server.runtimeCSSAssetStamp() == firstStamp {
		t.Fatal("runtime asset stamp did not change after settings changed")
	}
	body := server.runtimeCSS()
	if !strings.Contains(body, "--toast-duration: 0s") || !strings.Contains(body, "--toast-duration-warning: 12s") || !strings.Contains(body, "--color-primary:") {
		t.Fatalf("runtime.css omitted updated settings: %s", body)
	}
}

func contrastRatioRGB(foreground, background string) float64 {
	red, green, blue := parseRGB(foreground)
	backgroundRed, backgroundGreen, backgroundBlue := parseRGB(background)
	return contrastRatio(red, green, blue, backgroundRed, backgroundGreen, backgroundBlue)
}
