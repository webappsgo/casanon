package storage

import (
	"context"
	"testing"
)

func TestRecordSystemEventWritesOperationsAuditRecord(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close storage: %v", err)
		}
	}()
	if err := store.RecordSystemEvent(context.Background(), "server.maintenance_entered", `{"reason":"database_connection"}`); err != nil {
		t.Fatal(err)
	}
	var category, action, actorType, actorID, details string
	err = store.serverRead.QueryRowContext(context.Background(), `SELECT category, action, actor_type, actor_id, details FROM audit_log WHERE action = ?`, "server.maintenance_entered").Scan(&category, &action, &actorType, &actorID, &details)
	if err != nil {
		t.Fatal(err)
	}
	if category != "operations" || action != "server.maintenance_entered" || actorType != "system" || actorID != "system" || details != `{"reason":"database_connection"}` {
		t.Fatalf("system audit record = %q %q %q %q %q", category, action, actorType, actorID, details)
	}
	if err := store.RecordSystemEvent(context.Background(), "security.unrelated", "{}"); err == nil {
		t.Fatal("RecordSystemEvent accepted a non-server action")
	}
}
