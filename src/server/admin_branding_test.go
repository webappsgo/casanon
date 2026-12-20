package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminBrandingAPIValidatesAndUpdatesSettings(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "branding-admin", "branding@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	saved := make(map[string]any)
	settings := map[string]any{"branding.title": "Old"}
	handler := New(Options{
		Store: store, AdminPath: "administration", ServerSettings: settings,
		SaveServerSettings: func(values map[string]any) error {
			for key, value := range values {
				saved[key] = value
			}
			return nil
		},
	})
	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	response := request(`{"branding":{"title":"Cas anon","description":"Gateway metadata"},"web":{"ui":{"theme":"light"}},"seo":{"keywords":["dns","privacy"],"author":"Example Team","noindex":true,"canonical":"https://gateway.example.test","opengraph":{"enabled":true},"twitter":{"enabled":true}}}`)
	if response.Code != http.StatusOK || saved["branding.title"] != "Cas anon" || saved["web.ui.theme"] != "light" {
		t.Fatalf("branding PATCH = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	for _, want := range []string{`<title>Help - Cas anon</title>`, `name="description" content="Gateway metadata"`, `name="keywords" content="dns, privacy"`, `rel="canonical" href="https://gateway.example.test/server/help"`} {
		if !strings.Contains(pageResponse.Body.String(), want) {
			t.Errorf("branded public page omitted %q", want)
		}
	}
	if pageResponse.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Errorf("X-Robots-Tag = %q", pageResponse.Header().Get("X-Robots-Tag"))
	}
	response = request(`{"seo":{"verification":{"google":"Abc_123","custom":[{"property":"fb:app_id","content":"12345"}]}}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("verification PATCH = %d %s", response.Code, response.Body.String())
	}
	verifiedPage := httptest.NewRecorder()
	handler.ServeHTTP(verifiedPage, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if !strings.Contains(verifiedPage.Body.String(), `name="google-site-verification" content="Abc_123"`) || !strings.Contains(verifiedPage.Body.String(), `property="fb:app_id" content="12345"`) {
		t.Fatalf("verification metadata was not rendered: %s", verifiedPage.Body.String())
	}
	response = request(`{"seo":{"verification":{"google":"<script>"}}}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid verification code status = %d, want 422", response.Code)
	}
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if apiResponse.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Errorf("API X-Robots-Tag = %q", apiResponse.Header().Get("X-Robots-Tag"))
	}
	response = request(`{"seo":{"title_separator":"123456789"}}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("long title separator status = %d, want 422: %s", response.Code, response.Body.String())
	}
	response = request(`{"branding":{"unknown":"value"}}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown setting status = %d, want 400: %s", response.Code, response.Body.String())
	}
	response = request(`{"branding":{"logo":"not-installed.svg"}}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing image asset status = %d, want 422: %s", response.Code, response.Body.String())
	}
	response = request(`{"branding":{"logo":"data:image/png;base64,` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'a'}, maxBrandingImageSize+1)) + `"}}`)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized data image status = %d, want 413: %s", response.Code, response.Body.String())
	}
}

func TestAdminSEOVerificationPageAndSave(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "seo-admin", "seo@example.test")
	if err := store.CreateSession(ctx, admin, "seo-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{Store: store, AdminPath: "administration", SaveServerSettings: func(values map[string]any) error {
		saved = values
		return nil
	}})
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/seo", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "seo-admin-session"})
	handler.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("SEO page status = %d: %s", page.Code, page.Body.String())
	}
	for _, expected := range []string{"SEO Verification", "Google verification code", "Bing verification code", "Yandex verification code", "Custom tags", `<textarea class="input" id="verification-custom"`, `action="/server/administration/seo"`} {
		if !strings.Contains(page.Body.String(), expected) {
			t.Errorf("SEO page omitted %q", expected)
		}
	}
	csrf := signedTestCSRF(handler, "seo-verification-form")
	form := "csrf_token=" + csrf + "&verification.google=SearchConsole123"
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/seo", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "seo-admin-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/seo?saved=1") || saved["seo.verification.google"] != "SearchConsole123" {
		t.Fatalf("SEO save = %d location=%q saved=%#v body=%s", response.Code, response.Header().Get("Location"), saved, response.Body.String())
	}
}

func TestAdminOperatorContentAPIUpdatesPreviewsAndResets(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "content-admin", "content@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	settings := make(map[string]any)
	deleted := []string{}
	handler := New(Options{
		Store: store, AdminPath: "administration", ServerSettings: settings,
		SaveServerSettings: func(values map[string]any) error {
			for key, value := range values {
				settings[key] = value
			}
			return nil
		},
		DeleteServerSettings: func(keys []string) error {
			deleted = append(deleted, keys...)
			for _, key := range keys {
				delete(settings, key)
			}
			return nil
		},
	})
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	updated := request(http.MethodPatch, "/api/v1/server/administration/pages/about", `{"body":"## Operator detail","format":"md"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"preview":"\u003ch3\u003eOperator detail`) {
		t.Fatalf("PATCH content page = %d %s", updated.Code, updated.Body.String())
	}
	footer := request(http.MethodPatch, "/api/v1/server/administration/footer", `{"html":"<p>Footer note</p>"}`)
	if footer.Code != http.StatusOK || !strings.Contains(footer.Body.String(), `Footer note`) {
		t.Fatalf("PATCH footer = %d %s", footer.Code, footer.Body.String())
	}
	reset := request(http.MethodDelete, "/api/v1/server/administration/pages/about", "")
	if reset.Code != http.StatusOK || len(deleted) != 2 || settings["branding.content.about.body"] != nil {
		t.Fatalf("DELETE page = %d %s; deleted=%v settings=%#v", reset.Code, reset.Body.String(), deleted, settings)
	}
}

func TestAdminBrandingPageAndMultipartImageUpload(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "branding-page-admin", "branding-page@example.test")
	if err := store.CreateSession(ctx, admin, "branding-page-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	saved := map[string]any{}
	handler := New(Options{
		Store: store, AdminPath: "administration", DataDir: dataDir,
		SaveServerSettings: func(values map[string]any) error {
			saved = values
			return nil
		},
	})
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/branding", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "branding-page-session"})
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("branding page status = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, field := range []string{`name="title"`, `name="tagline"`, `name="theme"`, `name="keywords"`, `name="opengraph.enabled"`, `name="twitter.card"`} {
		if !strings.Contains(pageResponse.Body.String(), field) {
			t.Errorf("branding page omitted %s", field)
		}
	}
	csrf := signedTestCSRF(handler, "branding-form-csrf")
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("csrf_token", csrf)
	_ = writer.WriteField("title", "Cas anon")
	_ = writer.WriteField("theme", "dark")
	_ = writer.WriteField("title_separator", " / ")
	file, err := writer.CreateFormFile("logo_file", "logo.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write([]byte("\x89PNG\r\n\x1a\n"))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/branding", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "branding-page-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || saved["branding.title"] != "Cas anon" || saved["web.ui.theme"] != "dark" {
		t.Fatalf("branding form = %d %s; saved=%#v", response.Code, response.Body.String(), saved)
	}
	filename, ok := saved["branding.logo"].(string)
	if !ok || filepath.Base(filename) != filename {
		t.Fatalf("uploaded logo setting = %#v", saved["branding.logo"])
	}
	if _, err := os.Stat(filepath.Join(dataDir, "assets", filename)); err != nil {
		t.Fatalf("uploaded logo asset missing: %v", err)
	}
	assetRequest := httptest.NewRequest(http.MethodGet, "/assets/"+filename, nil)
	assetResponse := httptest.NewRecorder()
	handler.ServeHTTP(assetResponse, assetRequest)
	if assetResponse.Code != http.StatusOK || assetResponse.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("uploaded asset response = %d, content type %q", assetResponse.Code, assetResponse.Header().Get("Content-Type"))
	}
	adminRequest := httptest.NewRequest(http.MethodGet, "/server/administration/branding", nil)
	adminRequest.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "branding-page-session"})
	adminResponse := httptest.NewRecorder()
	handler.ServeHTTP(adminResponse, adminRequest)
	if !strings.Contains(adminResponse.Body.String(), `class="admin-brand-logo" src="/assets/`+filename) {
		t.Fatalf("admin shell omitted configured brand logo: %s", adminResponse.Body.String())
	}
}

func TestBrandingImageTypeRejectsActiveSVGAndInvalidICO(t *testing.T) {
	if validBrandingSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)) {
		t.Fatal("active SVG was accepted")
	}
	if validBrandingSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><style>body{}</style></svg>`)) {
		t.Fatal("SVG with a style element was accepted")
	}
	if _, _, err := brandingImageType("icon.ico", []byte("invalid")); err == nil {
		t.Fatal("invalid ICO image was accepted")
	}
}
