package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
	_ "modernc.org/sqlite"
)

func TestAdminInviteAPIIsOneTimeAndOwnerScoped(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	store, err := storage.Open(ctx, storeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	owner := createInviteAPITestAdmin(t, store, "steward", "steward@example.test")
	other := createInviteAPITestAdmin(t, store, "operator", "operator@example.test")
	ownerToken, err := store.CreateAdminToken(ctx, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := store.CreateAdminToken(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, ServerSettings: map[string]any{"server.public_origin": "https://example.com"}})
	path := "/api/v1/server/administration/admins/invite"
	request := httptest.NewRequest(http.MethodPost, "http://example.com"+path, strings.NewReader(`{"max_uses":1}`))
	request.Header.Set("Authorization", "Bearer "+ownerToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create invite = %d %s", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			ID      string `json:"id"`
			URL     string `json:"url"`
			MaxUses int64  `json:"max_uses"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.ID == "" || created.Data.MaxUses != 1 || !strings.HasPrefix(created.Data.URL, "https://example.com/server/auth/invite/server/") {
		t.Fatalf("create invite response = %+v", created.Data)
	}
	token := strings.TrimPrefix(created.Data.URL, "https://example.com/server/auth/invite/server/")
	if token == "" {
		t.Fatal("created invite URL did not contain a token")
	}
	listPath := "/api/v1/server/administration/admins/invites"
	request = httptest.NewRequest(http.MethodGet, listPath, nil)
	request.Header.Set("Authorization", "Bearer "+ownerToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), token) || strings.Contains(response.Body.String(), created.Data.URL) {
		t.Fatalf("invite list leaked one-time URL or failed: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, listPath, nil)
	request.Header.Set("Authorization", "Bearer "+otherToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), created.Data.ID) {
		t.Fatalf("another admin saw invitation: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, listPath+"/"+created.Data.ID, nil)
	request.Header.Set("Authorization", "Bearer "+otherToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner revoke = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodDelete, listPath+"/"+created.Data.ID, nil)
	request.Header.Set("Authorization", "Bearer "+ownerToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"revoked"`) {
		t.Fatalf("owner revoke = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/server/"+token, nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("revoked invite validation = %d", response.Code)
	}
}

func TestAdminInviteServerPageRequiresCSRFAndDisclosesLinkOnce(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "steward", "steward@example.test")
	createInviteAPITestAdmin(t, store, "operator", "operator@example.test")
	if err := store.CreateSession(ctx, admin, "invite-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, ServerSettings: map[string]any{"server.public_origin": "https://example.com"}})
	csrf := signedTestCSRF(handler, "invite-page-csrf")
	path := "/server/administration/admins"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "invite-admin-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Administrator accounts: 2") || strings.Contains(response.Body.String(), "operator") {
		t.Fatalf("admin page did not preserve aggregate-only privacy: %d", response.Code)
	}
	values := url.Values{"max_uses": {"1"}}
	post := func(token string) *httptest.ResponseRecorder {
		formValues := url.Values{"csrf_token": {token}, "max_uses": values["max_uses"]}
		form := formValues.Encode()
		req := sameOriginTestRequest(http.MethodPost, "http://example.com/server/administration/admins/invite", strings.NewReader(form))
		if token == "wrong" {
			req.Header.Set("Origin", "https://attacker.example.test")
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "invite-admin-session"})
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if denied := post("wrong"); denied.Code != http.StatusForbidden {
		t.Fatalf("invite POST without valid CSRF = %d", denied.Code)
	}
	created := post(csrf)
	if created.Code != http.StatusSeeOther || !hasServerFlashRedirect(created.Header().Get("Location"), path+"?status=created") {
		t.Fatalf("invite creation = %d %q %s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	var oneTime *http.Cookie
	for _, cookie := range created.Result().Cookies() {
		if cookie.Name == "casanon_admin_invite_once" {
			oneTime = cookie
		}
	}
	if oneTime == nil {
		t.Fatal("one-time invitation cookie missing")
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "invite-admin-session"})
	request.AddCookie(oneTime)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/server/auth/invite/server/") {
		t.Fatalf("one-time invitation page = %d", response.Code)
	}
	linkStart := strings.Index(response.Body.String(), "/server/auth/invite/server/")
	link := strings.Fields(response.Body.String()[linkStart:])[0]
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "invite-admin-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), link) {
		t.Fatal("one-time invitation URL was shown again")
	}
}

func TestAdminInviteAcceptanceAPIValidatesAndConsumesToken(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	store, err := storage.Open(ctx, storeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	owner := createInviteAPITestAdmin(t, store, "steward", "steward@example.test")
	invite, token, err := store.CreateAdminInvite(ctx, owner.ID, 1, nil)
	if err != nil || invite.ID == "" {
		t.Fatalf("create invitation: %+v %v", invite, err)
	}
	handler := New(Options{Store: store})
	path := "/api/v1/server/auth/invite/server/" + token
	request := httptest.NewRequest(http.MethodGet, path, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid":true`) {
		t.Fatalf("validate invitation = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"username":"new-admin","email":"new-admin@example.test","password":"long enough password"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"status":"active"`) || strings.Contains(response.Body.String(), "long enough password") {
		t.Fatalf("accept invitation = %d %s", response.Code, response.Body.String())
	}
	var action, creator, createdUsername, details string
	auditDB, err := sql.Open("sqlite", filepath.Join(storeDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditDB.Close() }()
	if err := auditDB.QueryRowContext(ctx, `SELECT action, actor_id, target_id, details FROM audit_log WHERE action = 'admin.created'`).Scan(&action, &creator, &createdUsername, &details); err != nil {
		t.Fatalf("read admin-created audit event: %v", err)
	}
	if action != "admin.created" || creator != owner.Username || createdUsername != "new-admin" || details != "created by "+owner.Username {
		t.Fatalf("admin-created audit event = %q %q %q %q", action, creator, createdUsername, details)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"username":"other-admin","email":"other@example.test","password":"long enough password"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("used invitation accepted twice = %d", response.Code)
	}
}

func createInviteAPITestAdmin(t *testing.T, store *storage.Store, username, email string) storage.Admin {
	t.Helper()
	admin, err := store.CreateAdmin(context.Background(), username, email, "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(context.Background(), admin.ID); err != nil {
		t.Fatal(err)
	}
	return admin
}
