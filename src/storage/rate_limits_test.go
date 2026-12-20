package storage

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/ratelimit"
)

func TestPersistentRateLimitIncludesTheRequestThatExceedsTheBudget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	limit := ratelimit.Limit{Requests: 2, Window: time.Minute}
	for request := 1; request <= 2; request++ {
		decision, err := store.CheckAndIncrement(ctx, "ip:192.0.2.1:read", now, limit, 48*time.Hour)
		if err != nil || !decision.Allowed {
			t.Fatalf("request %d = %+v, err = %v; want allowed", request, decision, err)
		}
	}
	decision, err := store.CheckAndIncrement(ctx, "ip:192.0.2.1:read", now, limit, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("request above the configured budget was allowed")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	decision, err = store.CheckAndIncrement(ctx, "ip:192.0.2.1:read", now, limit, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("rate-limit counter did not persist across store reopen")
	}
}
