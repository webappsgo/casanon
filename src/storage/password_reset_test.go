package storage

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPasswordResetIsNonConsumingUntilAtomicCompletion(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "resetadmin", "reset@example.test", "old-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.usersWrite.ExecContext(ctx, `UPDATE admins SET email_verified = 1 WHERE id = ?`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "reset-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token := "one-time-password-reset-token"
	now := time.Now().UTC()
	if err := store.CreatePasswordReset(ctx, admin.ID, token, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if id, err := store.ValidatePasswordReset(ctx, token, now); err != nil || id != admin.ID {
			t.Fatalf("validation %d = id %d, err %v", attempt, id, err)
		}
	}
	id, err := store.ConsumePasswordReset(ctx, token, "new-hash", 3, now)
	if err != nil || id != admin.ID {
		t.Fatalf("consume = id %d, err %v", id, err)
	}
	if _, err := store.ValidatePasswordReset(ctx, token, now); !errors.Is(err, ErrPasswordResetInvalid) {
		t.Fatalf("replay validation error = %v", err)
	}
	if _, hash, err := store.AuthenticateAdmin(ctx, "resetadmin"); err != nil || hash != "new-hash" {
		t.Fatalf("updated password hash = %q, err %v", hash, err)
	}
	if _, err := store.AdminForSession(ctx, "reset-session"); err == nil {
		t.Fatal("password reset left an administrator session active")
	}
	history, err := store.AdminPasswordHistory(ctx, admin.ID, 3)
	if err != nil || len(history) != 1 || history[0] != "old-hash" {
		t.Fatalf("password history = %v, err %v", history, err)
	}
}

func TestPasswordResetRequiresVerifiedEnabledAdminAndRejectsExpiry(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "unverified", "unverified@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreatePasswordReset(ctx, admin.ID, "unverified-token", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("created reset token for an unverified email")
	}
	if _, err := store.usersWrite.ExecContext(ctx, `UPDATE admins SET email_verified = 1 WHERE id = ?`, admin.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.CreatePasswordReset(ctx, admin.ID, "expired-token", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.usersWrite.ExecContext(ctx, `UPDATE password_resets SET expires_at = ?`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidatePasswordReset(ctx, "expired-token", now); !errors.Is(err, ErrPasswordResetInvalid) {
		t.Fatalf("expired token error = %v", err)
	}
}
