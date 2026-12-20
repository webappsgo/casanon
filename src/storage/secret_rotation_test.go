package storage

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBeginManagedSecretRotationPersistsPreviousValueAndIntent(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	started := time.Date(2026, 12, 17, 15, 0, 0, 0, time.FixedZone("offset", -5*60*60))
	until := started.Add(7 * 24 * time.Hour)
	intent := ManagedSecretRotationIntent{
		Actor: "steward",
		Reason: "scheduled key rotation",
		Source: "192.0.2.4",
		StartedAt: started,
	}
	if err := store.BeginManagedSecretRotation(ctx, "installation_secret", "cHJldmlvdXM=", until, intent); err != nil {
		t.Fatalf("begin managed secret rotation: %v", err)
	}
	previous, found, err := store.ReadAppSecret(ctx, "installation_secret_previous")
	if err != nil || !found || previous != "cHJldmlvdXM=" {
		t.Fatalf("previous value = %q, found=%t, err=%v", previous, found, err)
	}
	expiry, found, err := store.ReadAppSecret(ctx, "installation_secret_previous_until")
	if err != nil || !found || expiry != until.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("previous expiry = %q, found=%t, err=%v", expiry, found, err)
	}
	got, found, err := store.ReadManagedSecretRotationIntent(ctx, "installation_secret")
	if err != nil || !found {
		t.Fatalf("rotation intent found=%t, err=%v", found, err)
	}
	if got.Actor != intent.Actor || got.Reason != intent.Reason || got.Source != intent.Source || !got.StartedAt.Equal(started) {
		t.Fatalf("rotation intent = %+v, want %+v", got, intent)
	}
}

func TestBeginManagedSecretRotationRefusesASecondRotationWithoutOverwriting(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	started := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	intent := ManagedSecretRotationIntent{Actor: "admin", Reason: "rotate after incident", Source: "local", StartedAt: started}
	until := started.Add(30 * 24 * time.Hour)
	if err := store.BeginManagedSecretRotation(ctx, "encryption_key", "enc:v1:wrapped-old-key", until, intent); err != nil {
		t.Fatalf("begin first rotation: %v", err)
	}
	if err := store.BeginManagedSecretRotation(ctx, "encryption_key", "enc:v1:another-key", until, intent); !errors.Is(err, ErrManagedSecretRotationInProgress) {
		t.Fatalf("second rotation error = %v, want ErrManagedSecretRotationInProgress", err)
	}
	previous, _, err := store.ReadAppSecret(ctx, "encryption_key_previous")
	if err != nil || previous != "enc:v1:wrapped-old-key" {
		t.Fatalf("second rotation changed previous value to %q, err=%v", previous, err)
	}
}

func TestBeginManagedSecretRotationRollsBackPartialState(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	if _, err := store.serverWrite.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?)`, "installation_secret_previous_until", "2027-01-01T00:00:00Z", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	intent := ManagedSecretRotationIntent{Actor: "admin", Reason: "rotate after incident", Source: "local", StartedAt: started}
	err = store.BeginManagedSecretRotation(ctx, "installation_secret", "previous", started.Add(time.Hour), intent)
	if !errors.Is(err, ErrManagedSecretRotationInProgress) {
		t.Fatalf("rotation with existing expiry error = %v, want ErrManagedSecretRotationInProgress", err)
	}
	if _, found, err := store.ReadAppSecret(ctx, "installation_secret_previous"); err != nil || found {
		t.Fatalf("partial previous value exists=%t, err=%v", found, err)
	}
	if _, found, err := store.ReadManagedSecretRotationIntent(ctx, "installation_secret"); err != nil || found {
		t.Fatalf("partial audit intent exists=%t, err=%v", found, err)
	}
}

func TestCompleteManagedSecretRotationKeepsPreviousValueUntilGraceExpires(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	started := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	until := started.Add(time.Hour)
	intent := ManagedSecretRotationIntent{Actor: "admin", Reason: "rotate after incident", Source: "local", StartedAt: started}
	if err := store.BeginManagedSecretRotation(ctx, "installation_secret", "previous", until, intent); err != nil {
		t.Fatalf("begin rotation: %v", err)
	}
	if err := store.CompleteManagedSecretRotation(ctx, "installation_secret"); err != nil {
		t.Fatalf("complete rotation: %v", err)
	}
	if _, found, err := store.ReadManagedSecretRotationIntent(ctx, "installation_secret"); err != nil || found {
		t.Fatalf("completed rotation intent found=%t, err=%v", found, err)
	}
	if previous, found, err := store.ReadAppSecret(ctx, "installation_secret_previous"); err != nil || !found || previous != "previous" {
		t.Fatalf("previous value after completion = %q, found=%t, err=%v", previous, found, err)
	}
	removed, err := store.PruneExpiredManagedSecretPrevious(ctx, until)
	if err != nil || removed != 1 {
		t.Fatalf("prune at grace expiry removed=%d, err=%v", removed, err)
	}
	for _, name := range []string{"installation_secret_previous", "installation_secret_previous_until"} {
		if _, found, err := store.ReadAppSecret(ctx, name); err != nil || found {
			t.Fatalf("expired row %q remains: found=%t, err=%v", name, found, err)
		}
	}
}

func TestPruneExpiredManagedSecretPreviousWaitsForMigrationIntent(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	started := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	until := started.Add(time.Hour)
	intent := ManagedSecretRotationIntent{Actor: "admin", Reason: "rotate after incident", Source: "local", StartedAt: started}
	if err := store.BeginManagedSecretRotation(ctx, "encryption_key", "enc:v1:wrapped", until, intent); err != nil {
		t.Fatalf("begin rotation: %v", err)
	}
	removed, err := store.PruneExpiredManagedSecretPrevious(ctx, until)
	if err != nil || removed != 0 {
		t.Fatalf("prune while migration pending removed=%d, err=%v", removed, err)
	}
	if err := store.CompleteManagedSecretRotation(ctx, "encryption_key"); err != nil {
		t.Fatalf("complete rotation: %v", err)
	}
	removed, err = store.PruneExpiredManagedSecretPrevious(ctx, until)
	if err != nil || removed != 1 {
		t.Fatalf("prune after migration removed=%d, err=%v", removed, err)
	}
}

func TestManagedSecretRotationRejectsInvalidNamesAndIntent(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	started := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	validIntent := ManagedSecretRotationIntent{Actor: "admin", Reason: "rotate after incident", Source: "local", StartedAt: started}
	until := started.Add(time.Hour)
	if err := store.BeginManagedSecretRotation(ctx, "csrf_token_secret", "previous", until, validIntent); err == nil {
		t.Fatal("rotation accepted an unmanaged secret name")
	}
	if err := store.BeginManagedSecretRotation(ctx, "installation_secret", "previous", until, ManagedSecretRotationIntent{Actor: "admin", Reason: "short", Source: "local", StartedAt: started}); err == nil {
		t.Fatal("rotation accepted a short audit reason")
	}
	if err := store.BeginManagedSecretRotation(ctx, "installation_secret", "previous", started, validIntent); err == nil {
		t.Fatal("rotation accepted an expiry before the start time")
	}
	if err := store.CompleteManagedSecretRotation(ctx, "cookie_signing_key"); err == nil {
		t.Fatal("completion accepted an unmanaged secret name")
	}
	if _, _, err := store.ReadManagedSecretRotationIntent(ctx, "csrf_token_secret"); err == nil {
		t.Fatal("intent read accepted an unmanaged secret name")
	}
}
