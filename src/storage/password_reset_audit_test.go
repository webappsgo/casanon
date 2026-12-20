package storage

import (
	"context"
	"testing"
)

func TestPasswordResetAuditEventsDoNotStoreSubmittedIdentity(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.RecordPasswordResetEvent(ctx, "user.password_reset_requested", "192.0.2.10", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordPasswordResetEvent(ctx, "user.password_reset_completed", "192.0.2.10", "42"); err != nil {
		t.Fatal(err)
	}
	var requested, completed int
	if err := store.serverRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'user.password_reset_requested' AND actor_ip = '192.0.2.10' AND target_id IS NULL`).Scan(&requested); err != nil {
		t.Fatal(err)
	}
	if err := store.serverRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'user.password_reset_completed' AND actor_ip = '192.0.2.10' AND target_type = 'admin' AND target_id = '42'`).Scan(&completed); err != nil {
		t.Fatal(err)
	}
	if requested != 1 || completed != 1 {
		t.Fatalf("reset audit events: requested=%d completed=%d", requested, completed)
	}
	if err := store.RecordPasswordResetEvent(ctx, "other.event", "192.0.2.10", ""); err == nil {
		t.Fatal("unexpected audit action was accepted")
	}
}
