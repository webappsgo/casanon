package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/storage"
	_ "modernc.org/sqlite"
)

func TestPasswordResetTokenIsRedactedFromAccessPath(t *testing.T) {
	secret := "very-secret-reset-token"
	if got := redactSensitiveTokenPath("/server/auth/password/reset/" + secret); got != "/server/auth/password/reset/[redacted]" {
		t.Fatalf("redacted reset path = %q", got)
	}
}

func TestPasswordResetRoutesUsePasswordResetRateClass(t *testing.T) {
	paths := []string{
		"/server/auth/password/forgot",
		"/server/auth/password/reset/a-token",
		"/api/v1/server/auth/password/forgot",
		"/api/v1/server/auth/password/reset",
	}
	for _, path := range paths {
		classes := requestRateClasses(httptest.NewRequest(http.MethodPost, path, nil))
		if !containsRateClass(classes, ratelimit.PasswordReset) {
			t.Errorf("%s does not use password reset rate class: %v", path, classes)
		}
	}
	for _, path := range []string{
		"/unrelated/auth/password/reset/token",
		"/server/auth/password/reset/token/extra",
		"/server/auth/password/reset/",
	} {
		if passwordResetRoute(path) {
			t.Errorf("unrelated path %q uses password reset rate class", path)
		}
	}
}

func TestPasswordForgotAPIUsesGenericResponseForUnknownIdentity(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, FQDN: "example.test"})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/forgot", strings.NewReader(`{"email":"nobody@example.test"}`))
	request.Host = "example.test"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), "If an enabled administrator account matches") {
		t.Fatalf("forgot API response = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "nobody@example.test") {
		t.Fatalf("forgot API response disclosed the submitted identity: %s", response.Body.String())
	}
}

func TestPasswordResetGETValidatesWithoutConsumingAndSetsNoStoreHeaders(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	hash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "resetadmin", "reset@example.test", hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	users, err := sql.Open("sqlite", filepath.Join(dir, "db", "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.ExecContext(ctx, `UPDATE admins SET email_verified = 1 WHERE id = ?`, admin.ID); err != nil {
		_ = users.Close()
		t.Fatal(err)
	}
	_ = users.Close()
	token := "non-consuming-reset-token"
	if err := store.CreatePasswordReset(ctx, admin.ID, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, FQDN: "example.test"})
	handler.csrfSecret = make([]byte, 32)
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/server/auth/password/reset/"+token, nil)
		request.Host = "example.test"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET attempt %d = %d %s", attempt, response.Code, response.Body.String())
		}
		if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("reset headers = Cache-Control %q, Referrer-Policy %q", response.Header().Get("Cache-Control"), response.Header().Get("Referrer-Policy"))
		}
		if !strings.Contains(response.Body.String(), `name="confirm_password"`) {
			t.Fatalf("reset form does not use the specified confirmation field: %s", response.Body.String())
		}
	}
}

func TestPasswordResetPOSTRequiresSameOriginAndCSRF(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, FQDN: "example.test"})
	request := httptest.NewRequest(http.MethodPost, "/server/auth/password/reset/token", strings.NewReader("password=correct+horse+battery+staple&confirm_password=correct+horse+battery+staple"))
	request.Host = "example.test"
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d %s", response.Code, response.Body.String())
	}
}
