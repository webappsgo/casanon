package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminContentPagesIndexListsEveryStandardEditor(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "pages-admin", "pages@example.test")
	if err := store.CreateSession(ctx, admin, "pages-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/pages", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "pages-admin-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("content pages index status = %d: %s", response.Code, response.Body.String())
	}
	for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
		if !strings.Contains(response.Body.String(), "/server/administration/pages/"+page) {
			t.Errorf("content pages index omitted %s editor", page)
		}
	}
}
