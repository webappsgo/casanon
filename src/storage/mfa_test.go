package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"testing"
)

func TestDisableAdminTOTPRequiresAndConsumesRecoveryKeyAtomically(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.usersWrite.ExecContext(ctx, `INSERT INTO totp_secrets (user_type, user_id, secret, state) VALUES ('admin', ?, 'enc:v1:test', 'active')`, admin.ID); err != nil {
		t.Fatal(err)
	}
	recoveryKey := "AABBCCDD"
	hash := sha256.Sum256([]byte(recoveryKey))
	if _, err := store.usersWrite.ExecContext(ctx, `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES ('admin', ?, 'set-1', ?, 'active')`, admin.ID, hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	if err := store.DisableAdminTOTP(ctx, admin.ID, "invalid-key"); !errors.Is(err, ErrRecoveryKeyInvalid) {
		t.Fatalf("invalid recovery key error = %v", err)
	}
	if _, _, err := store.ActiveTOTPSecret(ctx, "admin", admin.ID); err != nil {
		t.Fatalf("invalid recovery key disabled TOTP: %v", err)
	}
	if err := store.DisableAdminTOTP(ctx, admin.ID, recoveryKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ActiveTOTPSecret(ctx, "admin", admin.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("active TOTP lookup after disable = %v, want no rows", err)
	}
	var recoveryCount int
	if err := store.usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, admin.ID).Scan(&recoveryCount); err != nil {
		t.Fatal(err)
	}
	if recoveryCount != 0 {
		t.Fatalf("recovery keys without another factor = %d, want 0", recoveryCount)
	}
}

func TestReplaceAdminRecoveryKeysInvalidatesOldSetAtomically(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	oldKey := "AABBCCDD"
	oldHash := sha256.Sum256([]byte(oldKey))
	if _, err := store.usersWrite.ExecContext(ctx, `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES ('admin', ?, 'old-set', ?, 'active')`, admin.ID, hex.EncodeToString(oldHash[:])); err != nil {
		t.Fatal(err)
	}
	newHashes := make([]string, 10)
	for index := range newHashes {
		digest := sha256.Sum256([]byte{byte(index)})
		newHashes[index] = hex.EncodeToString(digest[:])
	}
	if err := store.ReplaceAdminRecoveryKeys(ctx, admin.ID, "new-set", newHashes); err != nil {
		t.Fatal(err)
	}
	if err := store.ConsumeRecoveryKey(ctx, "admin", admin.ID, oldKey); !errors.Is(err, ErrRecoveryKeyInvalid) {
		t.Fatalf("old recovery key error = %v, want ErrRecoveryKeyInvalid", err)
	}
	var count int
	if err := store.usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id = 'new-set' AND state = 'active' AND used_at IS NULL`, admin.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 10 {
		t.Fatalf("active new recovery keys = %d, want 10", count)
	}
}

func TestReplaceAdminRecoveryKeysRejectsInvalidSetWithoutChangingOldSet(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	oldHash := sha256.Sum256([]byte("AABBCCDD"))
	if _, err := store.usersWrite.ExecContext(ctx, `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES ('admin', ?, 'old-set', ?, 'active')`, admin.ID, hex.EncodeToString(oldHash[:])); err != nil {
		t.Fatal(err)
	}
	invalid := make([]string, 10)
	if err := store.ReplaceAdminRecoveryKeys(ctx, admin.ID, "new-set", invalid); err == nil {
		t.Fatal("invalid recovery-key hashes were accepted")
	}
	if err := store.ConsumeRecoveryKey(ctx, "admin", admin.ID, "AABBCCDD"); err != nil {
		t.Fatalf("old set changed after invalid replacement: %v", err)
	}
}
