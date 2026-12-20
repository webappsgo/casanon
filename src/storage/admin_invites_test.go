package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestAdminInviteAcceptanceIsAtomicAndOwnerScoped(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	owner := createActiveInviteTestAdmin(t, store, "steward", "steward@example.test")
	other := createActiveInviteTestAdmin(t, store, "operator", "operator@example.test")
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	invite, token, err := store.CreateAdminInvite(ctx, owner.ID, 1, &expires)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || invite.ID == "" || invite.MaxUses != 1 || invite.ExpiresAt == nil || !invite.ExpiresAt.Equal(expires) {
		t.Fatalf("created invite metadata = %+v", invite)
	}
	hash := sha256.Sum256([]byte(token))
	var storedHash string
	if err := store.usersRead.QueryRowContext(ctx, `SELECT code_hash FROM invites WHERE id = ?`, invite.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hex.EncodeToString(hash[:]) || storedHash == token {
		t.Fatal("invite token was not stored as its SHA-256 hash")
	}
	if _, err := store.ValidateAdminInvite(ctx, token); err != nil {
		t.Fatalf("valid invitation rejected: %v", err)
	}
	if err := store.AcceptAdminInvite(ctx, token, "new-admin", "new-admin@example.test", "argon2id-hash"); err != nil {
		t.Fatalf("accept valid invitation: %v", err)
	}
	if _, err := store.ValidateAdminInvite(ctx, token); !errors.Is(err, ErrInviteUnavailable) {
		t.Fatalf("consumed one-use invitation remained valid: %v", err)
	}
	if err := store.AcceptAdminInvite(ctx, token, "another-admin", "another@example.test", "argon2id-hash"); !errors.Is(err, ErrInviteUnavailable) {
		t.Fatalf("second acceptance error = %v", err)
	}
	ownerInvites, err := store.AdminInvites(ctx, owner.ID)
	if err != nil || len(ownerInvites) != 1 || ownerInvites[0].Status != "used" || ownerInvites[0].UseCount != 1 {
		t.Fatalf("owner invite history = %+v, err=%v", ownerInvites, err)
	}
	otherInvites, err := store.AdminInvites(ctx, other.ID)
	if err != nil || len(otherInvites) != 0 {
		t.Fatalf("other admin saw another admin's invites: %+v, err=%v", otherInvites, err)
	}
	var count int64
	if err := store.usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins WHERE username = 'new-admin' AND role = 'admin' AND enabled = 1`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("new admin/account transaction count = %d, err=%v", count, err)
	}
}

func TestAdminInviteFailuresLeaveInviteAvailableAndRevocationIsScoped(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	owner := createActiveInviteTestAdmin(t, store, "steward", "steward@example.test")
	other := createActiveInviteTestAdmin(t, store, "operator", "operator@example.test")
	invite, token, err := store.CreateAdminInvite(ctx, owner.ID, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	inviteID, err := strconv.ParseInt(invite.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptAdminInvite(ctx, token, "steward", "duplicate@example.test", "argon2id-hash"); !errors.Is(err, ErrInviteUnavailable) {
		t.Fatalf("duplicate username acceptance error = %v", err)
	}
	if _, err := store.ValidateAdminInvite(ctx, token); err != nil {
		t.Fatalf("failed account creation consumed the invitation: %v", err)
	}
	if revoked, err := store.RevokeAdminInvite(ctx, other.ID, inviteID); err != nil || revoked {
		t.Fatalf("another admin revoked invite: revoked=%t err=%v", revoked, err)
	}
	if _, err := store.ValidateAdminInvite(ctx, token); err != nil {
		t.Fatalf("unauthorized revocation changed invite: %v", err)
	}
	if revoked, err := store.RevokeAdminInvite(ctx, owner.ID, inviteID); err != nil || !revoked {
		t.Fatalf("owner revoke = %t, err=%v", revoked, err)
	}
	if revoked, err := store.RevokeAdminInvite(ctx, owner.ID, inviteID); err != nil || revoked {
		t.Fatalf("repeated revoke = %t, err=%v", revoked, err)
	}
	if _, err := store.ValidateAdminInvite(ctx, token); !errors.Is(err, ErrInviteUnavailable) {
		t.Fatalf("revoked invite remained valid: %v", err)
	}
	rows, err := store.AdminInvites(ctx, owner.ID)
	if err != nil || len(rows) != 1 || rows[0].Status != "revoked" {
		t.Fatalf("revoked invite history = %+v, err=%v", rows, err)
	}
}

func TestAdminInviteExpirationUnlimitedUsesAndManageSafeguards(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	primary := createActiveInviteTestAdmin(t, store, "steward", "steward@example.test")
	if _, _, _, err := store.SetAdminEnabled(ctx, primary.ID, "steward", false); !errors.Is(err, ErrAdminManageDenied) {
		t.Fatalf("primary admin disabled itself: %v", err)
	}
	if _, err := store.DeleteManagedAdmin(ctx, primary.ID, "steward"); !errors.Is(err, ErrAdminManageDenied) {
		t.Fatalf("primary admin deleted itself: %v", err)
	}
	if _, _, _, err := store.SetAdminEnabled(ctx, primary.ID, "missing-admin", false); !errors.Is(err, ErrAdminNotFound) {
		t.Fatalf("unknown admin disable error = %v", err)
	}
	secondary := createActiveInviteTestAdmin(t, store, "secondary", "secondary@example.test")
	if err := store.CreateSession(ctx, secondary, "secondary-active-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	secondaryToken, err := store.CreateAdminToken(ctx, secondary.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, sessionsRevoked, changed, err := store.SetAdminEnabled(ctx, primary.ID, "secondary", false)
	if err != nil || !changed || sessionsRevoked != 1 {
		t.Fatalf("disable second administrator: changed=%t sessions=%d err=%v", changed, sessionsRevoked, err)
	}
	if _, _, changed, err := store.SetAdminEnabled(ctx, primary.ID, "secondary", false); err != nil || changed {
		t.Fatalf("idempotent disable: changed=%t err=%v", changed, err)
	}
	if _, err := store.AdminForSession(ctx, "secondary-active-session"); err == nil {
		t.Fatal("disabled admin session remained active")
	}
	if _, err := store.AdminForToken(ctx, secondaryToken); !errors.Is(err, ErrAdminTokenInvalid) {
		t.Fatalf("disabled admin token remained active: %v", err)
	}
	if _, _, _, err := store.SetAdminEnabled(ctx, secondary.ID, "steward", false); !errors.Is(err, ErrAdminManageDenied) {
		t.Fatalf("final active administrator disabled: %v", err)
	}
	if _, err := store.DeleteManagedAdmin(ctx, primary.ID, "secondary"); err != nil {
		t.Fatalf("delete a non-primary disabled admin: %v", err)
	}
	expired, expiredToken, err := store.CreateAdminInvite(ctx, primary.ID, 1, func() *time.Time { value := time.Now().Add(-time.Hour); return &value }())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateAdminInvite(ctx, expiredToken); !errors.Is(err, ErrInviteUnavailable) {
		t.Fatalf("expired invitation remained valid (row %s): %v", expired.ID, err)
	}
	var expiredStatus string
	if err := store.usersRead.QueryRowContext(ctx, `SELECT status FROM invites WHERE id = ?`, expired.ID).Scan(&expiredStatus); err != nil || expiredStatus != "expired" {
		t.Fatalf("expired invitation status = %q, err=%v", expiredStatus, err)
	}
	unlimited, token, err := store.CreateAdminInvite(ctx, primary.ID, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"first-admin", "second-admin"} {
		if err := store.AcceptAdminInvite(ctx, token, username, username+"@example.test", "argon2id-hash"); err != nil {
			t.Fatalf("unlimited invite acceptance for %s: %v", username, err)
		}
	}
	if _, err := store.ValidateAdminInvite(ctx, token); err != nil {
		t.Fatalf("unlimited invitation exhausted: %v", err)
	}
	if unlimited.MaxUses != 0 {
		t.Fatalf("unlimited invite max uses = %d", unlimited.MaxUses)
	}
	if _, _, err := store.CreateAdminInvite(ctx, primary.ID, -1, nil); err == nil {
		t.Fatal("negative max uses accepted")
	}
	if _, _, err := store.CreateAdminInvite(ctx, primary.ID, 101, nil); err == nil {
		t.Fatal("max uses above 100 accepted")
	}
}

func createActiveInviteTestAdmin(t *testing.T, store *Store, username, email string) Admin {
	t.Helper()
	admin, err := store.CreateAdmin(context.Background(), username, email, "argon2id-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(context.Background(), admin.ID); err != nil {
		t.Fatal(err)
	}
	return admin
}
