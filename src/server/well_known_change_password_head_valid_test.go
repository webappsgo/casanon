package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestWellKnownChangePasswordHEADRedirectsAdminWithoutBody(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "head-password-admin", "head@example.test")
	const session = "head-change-password-session"
	if err := store.CreateSession(ctx, admin, session, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodHead, "/.well-known/change-password", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: session})
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/server/administration/head-password-admin/profile" {
		t.Fatalf("HEAD redirect = %d to %q, want 302 to admin profile", response.Code, response.Header().Get("Location"))
	}
	if response.Body.Len() != 0 || len(response.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("HEAD response mutated or wrote a body: cookies=%v body=%q", response.Header().Values("Set-Cookie"), response.Body.String())
	}
}
