package scheduler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func TestSchedulerContainsTaskPanicAndContinuesOtherTasks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	completed := make(chan struct{}, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	scheduler, err := New(store, []Task{
		{ID: "panic", Name: "Panicking task", Spec: "@every 10s", Enabled: true, Run: func(context.Context) error { panic("failure") }},
		{ID: "healthy", Name: "Healthy task", Spec: "@every 10s", Enabled: true, Run: func(context.Context) error { completed <- struct{}{}; return nil }},
	}, Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduler.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		scheduler.Wait()
	}()

	scheduler.mu.Lock()
	dueAt := scheduler.tasks["panic"].next
	scheduler.mu.Unlock()
	scheduler.due(ctx, dueAt)
	select {
	case <-completed:
	case <-time.After(2 * time.Second):
		t.Fatal("healthy task did not run alongside panicking task")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tasks, err := store.SchedulerTasks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, task := range tasks {
			if task.ID == "panic" && task.LastStatus == "failed" && task.LastError == "task panicked: failure" {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	tasks, err := store.SchedulerTasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal("panic was not recorded as a failed run", tasks)
}

func TestSchedulerHeartbeatAdvancesAfterPoll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	scheduled, err := New(store, nil, Options{PollInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduled.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		scheduled.Wait()
	}()
	first := scheduled.Heartbeat()
	if first.IsZero() {
		t.Fatal("scheduler heartbeat is empty after start")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if scheduled.Heartbeat().After(first) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("scheduler heartbeat did not advance after a poll")
}

func TestSchedulerRejectsInvalidAndTooFrequentSchedules(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	for _, schedule := range []string{"not a schedule", "@every 5s"} {
		_, err := New(store, []Task{{ID: "test", Name: "Test", Spec: schedule, Enabled: true, Run: func(context.Context) error { return nil }}}, Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err == nil {
			t.Errorf("New accepted invalid schedule %q", schedule)
		}
	}
	schedulerWithFallback, err := New(store, []Task{{ID: "fallback", Name: "Fallback", Spec: "invalid", FallbackSpec: "@every 10s", Enabled: true, Run: func(context.Context) error { return nil }}}, Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if got := schedulerWithFallback.tasks["fallback"].definition.Spec; got != "@every 10s" {
		t.Fatalf("invalid schedule fallback = %q, want @every 10s", got)
	}
	scheduler, err := New(store, []Task{{ID: "ok", Name: "OK", Spec: "@every 10s", Enabled: true, Run: func(context.Context) error { return nil }}}, Options{Timezone: "no/such-zone", DefaultZone: "not/a-zone", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if scheduler.zone.String() != "UTC" {
		t.Fatalf("timezone fallback = %q, want UTC", scheduler.zone)
	}
}

func TestParseScheduleSupportsDescriptorsAndCronFields(t *testing.T) {
	zone, err := time.LoadLocation("UTC")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		spec string
		want time.Time
	}{
		{"@hourly", time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)},
		{"*/15 1-3 1,15 * 1-5", time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)},
		{"0 3 * JAN,MAR MON-FRI", time.Date(2027, 1, 1, 3, 0, 0, 0, time.UTC)},
		{"0 3 * jan-mar mon-fri", time.Date(2027, 1, 1, 3, 0, 0, 0, time.UTC)},
	} {
		parsed, err := parseSchedule(test.spec, zone)
		if err != nil {
			t.Fatalf("parseSchedule(%q): %v", test.spec, err)
		}
		got := parsed.Next(time.Date(2026, 12, 15, 0, 59, 0, 0, time.UTC))
		if !got.Equal(test.want) {
			t.Errorf("Next(%q) = %s, want %s", test.spec, got, test.want)
		}
	}
	if _, err := parseSchedule("0 3 * FOO MON-FRI", zone); err == nil {
		t.Fatal("parseSchedule accepted an unknown month name")
	}
}

func TestCronScheduleHandlesDaylightSavingTransitions(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	gap, err := parseSchedule("30 2 * * *", zone)
	if err != nil {
		t.Fatal(err)
	}
	got := gap.Next(time.Date(2026, 3, 8, 1, 59, 0, 0, zone))
	want := time.Date(2026, 3, 8, 3, 0, 0, 0, zone)
	if !got.Equal(want) {
		t.Fatalf("spring-forward run = %s, want %s", got, want)
	}

	overlap, err := parseSchedule("30 1 * * *", zone)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EDT", -4*60*60)).In(zone)
	second := overlap.Next(first)
	if second.In(zone).Day() != 2 || second.In(zone).Hour() != 1 || second.In(zone).Minute() != 30 {
		t.Fatalf("fall-back schedule ran twice: next = %s", second.In(zone))
	}
}

func TestRunNowStartsKnownTaskAndPreventsOverlap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	started := make(chan struct{})
	finished := make(chan struct{})
	release := make(chan struct{})
	scheduler, err := New(store, []Task{{
		ID: "manual", Name: "Manual task", Enabled: true, Spec: "@every 1h",
		Run: func(context.Context) error { close(started); <-release; close(finished); return nil },
	}}, Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), PollInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduler.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		select {
		case <-release:
		default:
			close(release)
		}
		scheduler.Wait()
	}()
	if err := scheduler.RunNow(ctx, "missing"); !errors.Is(err, ErrUnknownTask) {
		t.Fatalf("RunNow unknown task error = %v", err)
	}
	if err := scheduler.RunNow(ctx, "manual"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("manual task did not start")
	}
	if err := scheduler.RunNow(ctx, "manual"); !errors.Is(err, ErrTaskRunning) {
		t.Fatalf("RunNow while task is active error = %v", err)
	}
	close(release)
	<-finished
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		history, err := store.SchedulerHistory(context.Background(), "manual", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) == 1 && history[0].Status == "success" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	scheduler.Wait()
	history, err := store.SchedulerHistory(context.Background(), "manual", 10)
	if err != nil || len(history) != 1 || history[0].Status != "success" {
		t.Fatalf("manual task history = %+v, err = %v", history, err)
	}
}

func TestSchedulerSettingsPersistAndRequiredTasksCannotBeDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	required, err := New(store, []Task{{ID: "session_cleanup", Name: "Session cleanup", Type: "local", Enabled: true, Spec: "@every 15m", Run: func(context.Context) error { return nil }}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := required.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if required.CanDisable("session_cleanup") {
		t.Fatal("required scheduler task was marked optional")
	}
	if err := required.UpdateSettings(ctx, "session_cleanup", "@every 20m", false); !errors.Is(err, ErrTaskRequired) {
		t.Fatalf("disabling required scheduler task error = %v, want ErrTaskRequired", err)
	}
	if err := required.UpdateSettings(ctx, "session_cleanup", "invalid", true); !errors.Is(err, ErrInvalidSchedule) {
		t.Fatalf("invalid scheduler schedule error = %v, want ErrInvalidSchedule", err)
	}

	optional, err := New(store, []Task{{ID: "backup_hourly", Name: "Hourly backup", Type: "local", Enabled: true, CanDisable: true, Spec: "@hourly", Run: func(context.Context) error { return nil }}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := optional.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if !optional.CanDisable("backup_hourly") {
		t.Fatal("optional scheduler task cannot be disabled")
	}
	if err := optional.UpdateSettings(ctx, "backup_hourly", "0 */2 * * *", false); err != nil {
		t.Fatal(err)
	}
	if err := optional.RunNow(ctx, "backup_hourly"); !errors.Is(err, ErrTaskDisabled) {
		t.Fatalf("RunNow on disabled task error = %v, want ErrTaskDisabled", err)
	}
	cancel()
	required.Wait()
	optional.Wait()

	reloadCtx, stopReload := context.WithCancel(context.Background())
	defer stopReload()
	reloaded, err := New(store, []Task{{ID: "backup_hourly", Name: "Hourly backup", Type: "local", Enabled: true, CanDisable: true, Spec: "@hourly", Run: func(context.Context) error { return nil }}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Start(reloadCtx); err != nil {
		t.Fatal(err)
	}
	reloaded.mu.Lock()
	gotEnabled := reloaded.tasks["backup_hourly"].definition.Enabled
	gotSchedule := reloaded.tasks["backup_hourly"].definition.Spec
	reloaded.mu.Unlock()
	if gotEnabled || gotSchedule != "0 */2 * * *" {
		t.Fatalf("reloaded settings = (%t, %q)", gotEnabled, gotSchedule)
	}
	stopReload()
	reloaded.Wait()
}

func TestSchedulerRetriesFailuresAndRecordsEveryAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	attempts := make(chan int, 4)
	var attempt int
	scheduled, err := New(store, []Task{{
		ID: "retry", Name: "Retry task", Type: "local", Enabled: true,
		RetryOnFail: true, RetryDelay: 10 * time.Millisecond, Spec: "@every 10s",
		Run: func(context.Context) error {
			attempt++
			attempts <- attempt
			if attempt < 4 {
				return fmt.Errorf("attempt %d failed", attempt)
			}
			return nil
		},
	}}, Options{PollInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduled.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := scheduled.RunNow(ctx, "retry"); err != nil {
		t.Fatal(err)
	}
	for expected := 1; expected <= 4; expected++ {
		select {
		case got := <-attempts:
			if got != expected {
				t.Fatalf("attempt = %d, want %d", got, expected)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("attempt %d did not execute", expected)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tasks, err := store.SchedulerTasks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(tasks) == 1 && tasks[0].LastStatus == "success" {
			if tasks[0].RunCount != 1 || tasks[0].FailCount != 3 {
				t.Fatalf("retry task counts = (%d success, %d failed)", tasks[0].RunCount, tasks[0].FailCount)
			}
			history, err := store.SchedulerHistory(ctx, "retry", 100)
			if err != nil || len(history) != 4 {
				t.Fatalf("retry task history = %d entries, err = %v", len(history), err)
			}
			cancel()
			scheduled.Wait()
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	tasks, err := store.SchedulerTasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal("retry task did not complete successfully", tasks)
}

func TestRetryBackoffDoublesAndSaturates(t *testing.T) {
	for retry, want := range map[int]time.Duration{1: 5 * time.Minute, 2: 10 * time.Minute, 3: 20 * time.Minute} {
		if got := retryBackoff(5*time.Minute, retry); got != want {
			t.Errorf("retryBackoff attempt %d = %s, want %s", retry, got, want)
		}
	}
	if got := retryBackoff(time.Duration(1<<62), 2); got != time.Duration(1<<63-1) {
		t.Errorf("retryBackoff overflow = %s, want maximum duration", got)
	}
}

func TestSchedulerAppliesConfiguredTaskTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	scheduled, err := New(store, []Task{{
		ID: "timeout", Name: "Timeout task", Type: "local", Enabled: true,
		Spec: "@every 10s", Timeout: 10 * time.Millisecond,
		Run: func(taskContext context.Context) error {
			<-taskContext.Done()
			return taskContext.Err()
		},
	}}, Options{PollInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduled.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := scheduled.RunNow(ctx, "timeout"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		history, err := store.SchedulerHistory(ctx, "timeout", 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) == 1 && history[0].Status == "failed" && history[0].Error == context.DeadlineExceeded.Error() {
			cancel()
			scheduled.Wait()
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("scheduled task did not stop at its configured timeout")
}

func TestSchedulerStopsAndLogsAtRetryExhaustion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	attempts := make(chan struct{}, 5)
	scheduled, err := New(store, []Task{{
		ID: "exhaust", Name: "Exhaust retries", Type: "local", Enabled: true,
		RetryOnFail: true, RetryDelay: 5 * time.Millisecond, Spec: "@every 10s",
		Run: func(context.Context) error {
			attempts <- struct{}{}
			return errors.New("temporary failure")
		},
	}}, Options{PollInterval: time.Millisecond, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduled.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := scheduled.RunNow(ctx, "exhaust"); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= maxTaskRetries+1; attempt++ {
		select {
		case <-attempts:
		case <-time.After(time.Second):
			t.Fatalf("attempt %d did not execute", attempt)
		}
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		history, err := store.SchedulerHistory(ctx, "exhaust", 100)
		if err != nil {
			t.Fatal(err)
		}
		allFinished := len(history) == maxTaskRetries+1
		for _, run := range history {
			allFinished = allFinished && run.Status == "failed" && run.FinishedAt != nil
		}
		if allFinished {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if len(attempts) != 0 {
		t.Fatalf("scheduler made %d extra attempts after exhaustion", len(attempts))
	}
	scheduled.mu.Lock()
	retryCount, retryAt := scheduled.tasks["exhaust"].retryCount, scheduled.tasks["exhaust"].retryAt
	scheduled.mu.Unlock()
	if retryCount != 0 || !retryAt.IsZero() {
		t.Fatalf("retry state after exhaustion = (%d, %s)", retryCount, retryAt)
	}
	cancel()
	scheduled.Wait()
	if !strings.Contains(logs.String(), "scheduled task retries exhausted") {
		t.Fatal("retry exhaustion was not logged at error level")
	}
}
