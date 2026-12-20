package storage

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestSchedulerTaskStateAndRunHistoryPersist(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	task := SchedulerTask{ID: "health_probe", Name: "Health probe", TaskType: "local", Enabled: true, Schedule: "@every 30s"}
	if err := store.SaveSchedulerTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	tasks, err := store.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("scheduler tasks = %+v, err = %v", tasks, err)
	}
	if tasks[0].ID != task.ID || tasks[0].TaskType != "local" || !tasks[0].Enabled || tasks[0].Schedule != task.Schedule {
		t.Fatalf("saved scheduler task = %+v", tasks[0])
	}

	started := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	historyID, err := store.StartSchedulerRun(ctx, task.ID, started)
	if err != nil {
		t.Fatal(err)
	}
	finished := started.Add(1500 * time.Millisecond)
	if err := store.FinishSchedulerRun(ctx, historyID, task.ID, started, finished, nil); err != nil {
		t.Fatal(err)
	}
	tasks, err = store.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("scheduler tasks after run = %+v, err = %v", tasks, err)
	}
	if tasks[0].LastStatus != "success" || tasks[0].RunCount != 1 || tasks[0].FailCount != 0 || tasks[0].LastRun == nil || !tasks[0].LastRun.Equal(time.Unix(finished.Unix(), 0).UTC()) {
		t.Fatalf("successful scheduler state = %+v", tasks[0])
	}

	historyID, err = store.StartSchedulerRun(ctx, task.ID, finished)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.FinishSchedulerRun(ctx, historyID, task.ID, finished, finished.Add(time.Second), errors.New("probe failed")); err != nil {
		t.Fatal(err)
	}
	tasks, err = store.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("scheduler tasks after failed run = %+v, err = %v", tasks, err)
	}
	if tasks[0].LastStatus != "failed" || tasks[0].LastError != "probe failed" || tasks[0].RunCount != 1 || tasks[0].FailCount != 1 {
		t.Fatalf("failed scheduler state = %+v", tasks[0])
	}
	history, err := store.SchedulerHistory(ctx, task.ID, 100)
	if err != nil || len(history) != 2 {
		t.Fatalf("scheduler history = %+v, err = %v", history, err)
	}
	if history[0].Status != "failed" || history[0].Error != "probe failed" || history[0].DurationMS != 1000 || history[1].Status != "success" {
		t.Fatalf("scheduler history rows = %+v", history)
	}
	if _, err := store.StartSchedulerRun(ctx, task.ID, finished.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if history, err = store.SchedulerHistory(ctx, task.ID, 100); err != nil || len(history) != 3 || history[0].Status != "running" {
		t.Fatalf("active scheduler history = %+v, err = %v", history, err)
	}
	if _, err := store.StartSchedulerRun(ctx, "missing", finished); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("starting unknown scheduler task error = %v, want sql.ErrNoRows", err)
	}
}

func TestUpdateSchedulerSettingsPersistsScheduleAndEnabledState(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SaveSchedulerTask(ctx, SchedulerTask{ID: "backup_hourly", Name: "Hourly backup", TaskType: "local", Enabled: true, Schedule: "@hourly"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateSchedulerSettings(ctx, "backup_hourly", "0 */2 * * *", false, nil); err != nil {
		t.Fatal(err)
	}
	tasks, err := store.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("scheduler tasks = %+v, err = %v", tasks, err)
	}
	if tasks[0].Enabled || tasks[0].Schedule != "0 */2 * * *" || tasks[0].NextRun != nil {
		t.Fatalf("updated scheduler settings = %+v", tasks[0])
	}
}
