package storage

import (
	"context"
	"testing"
)

func TestConnectionStatsIncludesOpenDatabaseHandles(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Ping(context.Background()); err != nil {
		t.Fatalf("ping store: %v", err)
	}
	open, inUse := store.ConnectionStats()
	if open < 1 {
		t.Fatalf("open connections = %d, want at least one", open)
	}
	if inUse < 0 || inUse > open {
		t.Fatalf("in-use connections = %d, open = %d", inUse, open)
	}
}
