package storage

import (
	"context"
	"testing"
)

func TestSetAndDeleteAppSecret(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("Open(): %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetAppSecret(ctx, "dns_validated_at", "2026-12-18T12:00:00Z"); err != nil {
		t.Fatalf("SetAppSecret(): %v", err)
	}
	if value, found, err := store.ReadAppSecret(ctx, "dns_validated_at"); err != nil || !found || value != "2026-12-18T12:00:00Z" {
		t.Fatalf("ReadAppSecret() = (%q, %t, %v)", value, found, err)
	}
	if err := store.DeleteAppSecret(ctx, "dns_validated_at"); err != nil {
		t.Fatalf("DeleteAppSecret(): %v", err)
	}
	if _, found, err := store.ReadAppSecret(ctx, "dns_validated_at"); err != nil || found {
		t.Fatalf("ReadAppSecret() after delete found=%t, err=%v", found, err)
	}
}
