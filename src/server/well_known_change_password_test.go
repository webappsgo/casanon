package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestWellKnownChangePasswordRedirectsByAdminSession(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "password-admin", "admin@example.test")
	if err := store.CreateSession(ctx, admin, "change-password-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, AdminPath: "administration"})

	for _, test := range []struct {
		name       string
		cookie     *http.Cookie
		wantTarget string
	}{
		{name: "anonymous", wantTarget: "/server/auth/password/forgot"},
		{
			name:       "authenticated admin",
			cookie:     &http.Cookie{Name: "casanon_admin_session", Value: "change-password-session"},
			wantTarget: "/server/administration/password-admin/profile",
		},
		{
			name:       "invalid session",
			cookie:     &http.Cookie{Name: "casanon_admin_session", Value: "invalid"},
			wantTarget: "/server/auth/password/forgot",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
			if test.cookie != nil {
				request.AddCookie(test.cookie)
			}
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != http.StatusFound || response.Header().Get("Location") != test.wantTarget {
				t.Fatalf("redirect = %d to %q, want 302 to %q", response.Code, response.Header().Get("Location"), test.wantTarget)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
			if response.Header().Get("Vary") != "Cookie" {
				t.Fatalf("Vary = %q, want Cookie", response.Header().Get("Vary"))
			}
		})
	}
}
