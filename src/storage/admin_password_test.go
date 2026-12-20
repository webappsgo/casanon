package storage

import (
	"context"
	"testing"
)

func TestChangeAdminPasswordRecordsHistoryAndRevokesOtherSessions(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.test", "old-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "current-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "other-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.ChangeAdminPassword(ctx, admin.ID, "old-hash", "new-hash", "current-session", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AdminForSession(ctx, "current-session"); err != nil {
		t.Fatalf("current session was revoked: %v", err)
	}
	if _, err := store.AdminForSession(ctx, "other-session"); err == nil {
		t.Fatal("other administrator session remained active")
	}
	if got, err := store.AdminPasswordHistory(ctx, admin.ID, 2); err != nil || len(got) != 1 || got[0] != "old-hash" {
		t.Fatalf("password history = %v, err=%v", got, err)
	}
	if _, hash, err := store.AuthenticateAdmin(ctx, "steward"); err != nil || hash != "new-hash" {
		t.Fatalf("stored password hash = %q, err=%v", hash, err)
	}
}
