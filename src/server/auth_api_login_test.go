package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAPILoginIssuesDistinctExpiringLoginTokens(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	var loginEmailTo, loginEmailBody string
	var loginEmailSubject string
	handler := New(Options{
		Store: store, FQDN: "example.test", EmailAvailable: func() bool { return true },
		SendContactEmail: func(_ context.Context, to, _, subject, body string) error {
			loginEmailTo, loginEmailSubject, loginEmailBody = to, subject, body
			return nil
		},
	})
	login := func() string {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"username":"steward","password":"correct horse battery staple"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("User-Agent", "Casanon test browser")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("login response = %d %s", response.Code, response.Body.String())
		}
		var result struct {
			OK   bool `json:"ok"`
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK || result.Data.Token == "" {
			t.Fatalf("login response payload = %+v, err = %v", result, err)
		}
		return result.Data.Token
	}
	first := login()
	second := login()
	if first == second {
		t.Fatal("consecutive logins returned the same token")
	}
	for _, token := range []string{first, second} {
		if _, err := store.AdminForToken(ctx, token); err != nil {
			t.Fatalf("issued login token rejected: %v", err)
		}
	}
	metadata, err := store.AdminTokens(ctx, admin.ID)
	if err != nil || len(metadata) != 2 {
		t.Fatalf("login token metadata = %+v, err = %v", metadata, err)
	}
	for _, token := range metadata {
		if !strings.HasPrefix(token.Name, "login-") || !token.Login || token.ExpiresAt == nil || time.Until(*token.ExpiresAt) > 24*time.Hour {
			t.Fatalf("login metadata = %+v", token)
		}
	}
	loginNotifications, err := store.AdminNotifications(ctx, admin.ID, false, storage.DefaultAdminNotificationRetentionDays)
	if err != nil || len(loginNotifications) != 1 || loginNotifications[0].Title != "New administrator login" {
		t.Fatalf("new-login notifications = %#v, err=%v", loginNotifications, err)
	}
	if loginEmailTo != "steward@example.net" || !strings.Contains(loginEmailSubject, "New Login Detected") || !strings.Contains(loginEmailBody, "Casanon test browser") || !strings.Contains(loginEmailBody, "http://example.test/") {
		t.Fatalf("new-login email = to %q, subject %q, body %q", loginEmailTo, loginEmailSubject, loginEmailBody)
	}
}

func TestAPILoginAcceptsSpecifiedIdentifierField(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"steward","password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("identifier login response = %d %s", response.Code, response.Body.String())
	}
}

func TestAPILoginAcceptsAdminEmailAsIdentifier(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"steward@example.net","password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("email identifier login response = %d %s", response.Code, response.Body.String())
	}
}

func TestAPILoginRejectsConflictingIdentifierFields(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"steward","username":"steward","password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("conflicting identifier response = %d %s", response.Code, response.Body.String())
	}
}

func TestAPIRecoveryLoginConsumesBothRecoveryKeyAndPartialSession(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	keys, hashes, err := newRecoveryKeySet()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceAdminRecoveryKeys(ctx, admin.ID, "test-set", hashes); err != nil {
		t.Fatal(err)
	}
	partial := "single-use-partial-token"
	if err := store.CreatePartialSession(ctx, "admin", admin.ID, partial, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	invalidRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/recovery/use", strings.NewReader(`{"partial_token":"`+partial+`","recovery_key":"invalid-key"}`))
	invalidRequest.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid recovery response = %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/recovery/use", strings.NewReader(`{"partial_token":"`+partial+`","recovery_key":"`+keys[0]+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("recovery login response = %d cache=%q %s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Token         string `json:"token"`
			RemainingKeys int    `json:"remaining_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK || result.Data.Token == "" || result.Data.RemainingKeys != 9 {
		t.Fatalf("recovery login response payload = %+v, err = %v", result, err)
	}
	if _, err := store.AdminForToken(ctx, result.Data.Token); err != nil {
		t.Fatalf("issued recovery login token rejected: %v", err)
	}
	notifications, err := store.AdminNotifications(ctx, admin.ID, false, storage.DefaultAdminNotificationRetentionDays)
	recoveryNoticeFound := false
	for _, notification := range notifications {
		if notification.Type == "security" && notification.Title == "Recovery key used" && strings.Contains(notification.Message, "9 unused recovery keys remain") {
			recoveryNoticeFound = true
		}
	}
	if err != nil || !recoveryNoticeFound {
		t.Fatalf("recovery notifications = %+v, err = %v", notifications, err)
	}
	if err := store.ConsumeRecoveryKey(ctx, "admin", admin.ID, keys[0]); !errors.Is(err, storage.ErrRecoveryKeyInvalid) {
		t.Fatalf("reused recovery key error = %v, want ErrRecoveryKeyInvalid", err)
	}
	if _, err := store.PartialSession(ctx, partial); err == nil {
		t.Fatal("reused partial token was still accepted")
	}
}
