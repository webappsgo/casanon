package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/storage"
	_ "modernc.org/sqlite"
)

func TestWellKnownChangePasswordHEADDoesNotDeleteStaleSession(t *testing.T) {
	ctx := context.Background()
	storeDir := t.TempDir()
	store, err := storage.Open(ctx, storeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "stale-session-admin", "stale@example.test")
	const session = "stale-change-password-session"
	if err := store.CreateSession(ctx, admin, session, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(session))
	db, err := sql.Open("sqlite", filepath.Join(storeDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE admin_sessions SET last_active = ? WHERE token_hash = ?`, time.Now().Unix()-25*60*60, hex.EncodeToString(hash[:])); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	server := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodHead, "/.well-known/change-password", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: session})
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/server/auth/password/forgot" {
		t.Fatalf("HEAD redirect = %d to %q, want 302 to password recovery", response.Code, response.Header().Get("Location"))
	}
	if response.Body.Len() != 0 {
		t.Fatalf("HEAD response body length = %d, want 0", response.Body.Len())
	}
	var remaining int
	db, err = sql.Open("sqlite", filepath.Join(storeDir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE token_hash = ?`, hex.EncodeToString(hash[:])).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("stale session rows after HEAD = %d, want 1", remaining)
	}
}
