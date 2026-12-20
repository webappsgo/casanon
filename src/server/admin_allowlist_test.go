package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminAllowlistPageAddsChecksAndKeepsConfigEntriesReadOnly(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "allowlist-admin", "allowlist@example.test")
	if err := store.CreateSession(ctx, admin, "allowlist-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration", SecurityAllowlist: []allowlist.Entry{{CIDR: "192.0.2.0/24", Description: "Configured network"}}})
	csrf := signedTestCSRF(handler, "allowlist-csrf-token")
	newRequest := func(method, path string, values url.Values) *http.Request {
		request := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "allowlist-session"})
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		return request
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest(http.MethodGet, "/server/administration/security/allowlist", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Configured network") || strings.Contains(response.Body.String(), "/delete\"><input") {
		t.Fatalf("allowlist page response = %d: %s", response.Code, response.Body.String())
	}
	values := url.Values{"csrf_token": {csrf}, "cidr": {"198.51.100.14"}, "description": {"CI runner"}}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest(http.MethodPost, "/server/administration/security/allowlist", values))
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "saved=added") {
		t.Fatalf("allowlist add response = %d, Location=%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest(http.MethodPost, "/server/administration/security/allowlist/check", url.Values{"csrf_token": {csrf}, "ip": {"198.51.100.14"}}))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "198.51.100.14/32") || !strings.Contains(response.Body.String(), "CI runner") {
		t.Fatalf("allowlist check response = %d: %s", response.Code, response.Body.String())
	}
	if _, err := store.AddSecurityAllowlist(ctx, "192.0.2.0/24", "hidden duplicate", admin.Username, "7", "127.0.0.1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	configID, _ := allowlist.ID("192.0.2.0/24")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest(http.MethodPost, "/server/administration/security/allowlist/"+configID+"/delete", url.Values{"csrf_token": {csrf}}))
	if response.Code != http.StatusConflict {
		t.Fatalf("configuration entry removal response = %d: %s", response.Code, response.Body.String())
	}
	entries, err := store.ListSecurityAllowlist(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("allowlist rows after configuration removal attempt = %+v, err=%v", entries, err)
	}
}

func TestAdminAllowlistAPIUsesCanonicalIDsAndBearerAuth(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "allowlist-api-admin", "allowlist-api@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration", SecurityAllowlist: []allowlist.Entry{{CIDR: "192.0.2.0/24", Description: "Configured network"}}})
	request := func(method, path, body string, withAuth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withAuth {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	path := "/api/v1/server/administration/security/allowlist"
	response := request(http.MethodGet, path, "", false)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated allowlist API status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	response = request(http.MethodGet, path, "", true)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"id":"MTkyLjAuMi4wLzI0"`) {
		t.Fatalf("allowlist API list response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, path, `{"cidr":"198.51.100.20","description":"CI runner"}`, true)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"cidr":"198.51.100.20/32"`) {
		t.Fatalf("allowlist API add response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, path, `{"cidr":"198.51.100.20/32"}`, true)
	if response.Code != http.StatusConflict {
		t.Fatalf("duplicate allowlist API status = %d, want %d", response.Code, http.StatusConflict)
	}
	response = request(http.MethodGet, path+"/check/198.51.100.20", "", true)
	var check struct {
		Data struct {
			Allowlisted bool   `json:"allowlisted"`
			CIDR        string `json:"cidr"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &check) != nil || !check.Data.Allowlisted || check.Data.CIDR != "198.51.100.20/32" {
		t.Fatalf("allowlist API check response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, path+"/check/not-an-ip", "", true)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid IP check status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	response = request(http.MethodDelete, path+"/MTkyLjAuMi4wLzI0", "", true)
	if response.Code != http.StatusConflict {
		t.Fatalf("configuration entry API removal status = %d, want %d", response.Code, http.StatusConflict)
	}
	id, _ := allowlist.ID("198.51.100.20/32")
	response = request(http.MethodDelete, path+"/"+id, "", true)
	if response.Code != http.StatusNoContent {
		t.Fatalf("admin allowlist API removal status = %d: %s", response.Code, response.Body.String())
	}
}
