package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSecurityAllowlistPersistenceAndAuditAreAtomic(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	store, err := Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	entry, err := store.AddSecurityAllowlist(ctx, "192.0.2.17", "Build runner", "steward", "7", "192.0.2.8", now)
	if err != nil {
		t.Fatal(err)
	}
	if entry.CIDR != "192.0.2.17/32" || entry.Description != "Build runner" || entry.AddedBy != "steward" || !entry.AddedAt.Equal(now) {
		t.Fatalf("created allowlist entry = %+v", entry)
	}
	if _, err := store.AddSecurityAllowlist(ctx, "192.0.2.17/32", "Duplicate", "steward", "7", "192.0.2.8", now); !errors.Is(err, ErrSecurityAllowlistDuplicate) {
		t.Fatalf("duplicate add error = %v", err)
	}
	entries, err := store.ListSecurityAllowlist(ctx)
	if err != nil || len(entries) != 1 || entries[0].CIDR != entry.CIDR {
		t.Fatalf("listed entries = %+v, err=%v", entries, err)
	}
	var action, actor, actorIP, targetID, details string
	if err := store.serverRead.QueryRowContext(ctx, `SELECT action, actor_id, actor_ip, target_id, details FROM audit_log WHERE action = 'security.ip_allowlisted'`).Scan(&action, &actor, &actorIP, &targetID, &details); err != nil {
		t.Fatal(err)
	}
	if action != "security.ip_allowlisted" || actor != "7" || actorIP != "192.0.2.8" || targetID != entry.CIDR || !strings.Contains(details, `"added_by":"steward"`) || !strings.Contains(details, `"description":"Build runner"`) {
		t.Fatalf("allowlist audit entry = %q %q %q %q %s", action, actor, actorIP, targetID, details)
	}
	if closed, err := store.DeleteSecurityAllowlist(ctx, entry.CIDR, "steward", "7", "192.0.2.8"); err != nil || !closed {
		t.Fatalf("delete entry = %v, err=%v", closed, err)
	}
	if closed, err := store.DeleteSecurityAllowlist(ctx, entry.CIDR, "steward", "7", "192.0.2.8"); err != nil || closed {
		t.Fatalf("second delete = %v, err=%v", closed, err)
	}
	var removals int
	if err := store.serverRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'security.ip_allowlist_removed'`).Scan(&removals); err != nil || removals != 1 {
		t.Fatalf("removal audit count = %d, err=%v", removals, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	entries, err = store.ListSecurityAllowlist(ctx)
	if err != nil || len(entries) != 0 {
		t.Fatalf("persisted allowlist after removal = %+v, err=%v", entries, err)
	}
}

func TestSecurityAllowlistRejectsInvalidBroadAndConfigurationIdentity(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	for _, input := range []struct {
		cidr, addedBy string
	}{
		{"not-an-ip", "steward"},
		{"10.0.0.0/7", "steward"},
		{"192.0.2.0/24", "config"},
	} {
		if _, err := store.AddSecurityAllowlist(ctx, input.cidr, "test", input.addedBy, "7", "192.0.2.8", time.Now()); err == nil {
			t.Errorf("AddSecurityAllowlist(%q, %q) unexpectedly succeeded", input.cidr, input.addedBy)
		}
	}
	entries, err := store.ListSecurityAllowlist(ctx)
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid inputs persisted: entries=%+v err=%v", entries, err)
	}
}
