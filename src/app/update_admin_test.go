package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
	"github.com/webappsgo/casanon/src/update"
)

func TestUpdateAdminOperationsSnapshotCheckApplyDismissAndRestart(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "update-admin", "update@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{Version: "1.0.0", ProjectName: "casanon", UpdateBranch: "stable", DataDir: t.TempDir()}
	operations := newUpdateAdminOperations(cfg, store, update.Client{}, func(context.Context, bool) (update.Result, error) {
		return update.Result{Current: "1.0.0", Latest: "1.0.0", Channel: "stable", Available: false}, nil
	}, true, &sync.RWMutex{}, nil)
	if _, err := operations.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	result, err := operations.Apply(ctx)
	if err != nil || result["state"] != "current" || result["current"] != "1.0.0" {
		t.Fatalf("Apply current release = %#v, %v", result, err)
	}
	if _, err := operations.Snapshot(ctx, admin.ID); err != nil {
		t.Fatalf("Snapshot without a saved check: %v", err)
	}
	checkedAt := time.Now().UTC()
	if err := store.SaveUpdateCheck(ctx, storage.UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.0.0", LatestVersion: "1.1.0", Available: true, CheckedAt: checkedAt}); err != nil {
		t.Fatal(err)
	}
	if err := operations.Dismiss(ctx, admin.ID, "1.1.0"); err != nil {
		t.Fatalf("Dismiss: %v", err)
	}
	snapshot, err := operations.Snapshot(ctx, admin.ID)
	if err != nil || snapshot["status"] != "available" || snapshot["update_available"] != true || snapshot["dismissed"] != true {
		t.Fatalf("fresh update snapshot = %#v, %v", snapshot, err)
	}
	if err := newUpdateAdminOperations(cfg, nil, update.Client{}, nil, true, nil, nil).Dismiss(ctx, admin.ID, "1.1.0"); err == nil {
		t.Fatal("Dismiss without storage succeeded")
	}
	if _, err := newUpdateAdminOperations(cfg, nil, update.Client{}, nil, true, nil, nil).Check(ctx); err == nil {
		t.Fatal("Check without a checker succeeded")
	}
	if _, err := newUpdateAdminOperations(cfg, nil, update.Client{}, func(context.Context, bool) (update.Result, error) {
		return update.Result{}, errors.New("check failed")
	}, true, nil, nil).Check(ctx); err == nil {
		t.Fatal("Check hid its checker error")
	}
	restarted := false
	if err := newUpdateAdminOperations(cfg, nil, update.Client{}, nil, true, nil, func() { restarted = true }).Restart(ctx); err != nil || !restarted {
		t.Fatalf("Restart callback = %v, err %v", restarted, err)
	}
	if err := operations.Restart(context.Background()); err == nil {
		t.Fatal("Restart without a callback succeeded")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := operations.Restart(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Restart with canceled context = %v", err)
	}
}
