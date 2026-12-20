package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type SchedulerTask struct {
	ID         string
	Name       string
	TaskType   string
	Enabled    bool
	Schedule   string
	LastRun    *time.Time
	NextRun    *time.Time
	LastStatus string
	LastError  string
	RunCount   int64
	FailCount  int64
	LockedBy   string
	LockedAt   *time.Time
}

type SchedulerRun struct {
	ID         int64
	TaskID     string
	StartedAt  time.Time
	FinishedAt *time.Time
	Status     string
	Error      string
	DurationMS int64
}

func (s *Store) SaveSchedulerTask(ctx context.Context, task SchedulerTask) error {
	task.ID = strings.TrimSpace(task.ID)
	task.Name = strings.TrimSpace(task.Name)
	task.Schedule = strings.TrimSpace(task.Schedule)
	if task.ID == "" || task.Name == "" || task.Schedule == "" {
		return errors.New("scheduler task id, name and schedule are required")
	}
	if task.TaskType == "" {
		task.TaskType = "global"
	}
	if task.TaskType != "global" && task.TaskType != "local" {
		return fmt.Errorf("invalid scheduler task type %q", task.TaskType)
	}
	enabled := 0
	if task.Enabled {
		enabled = 1
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO scheduler_tasks
		(id, name, task_type, enabled, schedule, last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?, NULLIF(?, ''), ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, task_type = excluded.task_type,
		enabled = excluded.enabled, schedule = excluded.schedule, next_run = excluded.next_run`, task.ID, task.Name,
		task.TaskType, enabled, task.Schedule, unixOrNil(task.LastRun), unixOrNil(task.NextRun),
		task.LastStatus, task.LastError, task.RunCount, task.FailCount, task.LockedBy, unixOrNil(task.LockedAt))
	if err != nil {
		return fmt.Errorf("save scheduler task: %w", err)
	}
	return nil
}

func (s *Store) SchedulerTasks(ctx context.Context) ([]SchedulerTask, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT id, name, task_type, enabled, schedule,
		last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at
		FROM scheduler_tasks ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list scheduler tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var tasks []SchedulerTask
	for rows.Next() {
		var task SchedulerTask
		var enabled int
		var lastRun, nextRun, lockedAt sql.NullInt64
		var lastStatus, lastError, lockedBy sql.NullString
		if err := rows.Scan(&task.ID, &task.Name, &task.TaskType, &enabled, &task.Schedule,
			&lastRun, &nextRun, &lastStatus, &lastError, &task.RunCount,
			&task.FailCount, &lockedBy, &lockedAt); err != nil {
			return nil, fmt.Errorf("read scheduler task: %w", err)
		}
		task.Enabled = enabled != 0
		task.LastStatus = lastStatus.String
		task.LastError = lastError.String
		task.LockedBy = lockedBy.String
		task.LastRun = timeFromUnix(lastRun)
		task.NextRun = timeFromUnix(nextRun)
		task.LockedAt = timeFromUnix(lockedAt)
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scheduler tasks: %w", err)
	}
	return tasks, nil
}

func (s *Store) SchedulerHistory(ctx context.Context, taskID string, limit int) ([]SchedulerRun, error) {
	return s.SchedulerHistoryPage(ctx, taskID, limit, 0)
}

func (s *Store) SchedulerHistoryPage(ctx context.Context, taskID string, limit, offset int) ([]SchedulerRun, error) {
	if strings.TrimSpace(taskID) == "" || limit < 1 || limit > 100 || offset < 0 {
		return nil, errors.New("scheduler history requires a task id, a limit from 1 to 100, and a nonnegative offset")
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT id, task_id, started_at, finished_at, status, error, duration_ms
		FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`, taskID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list scheduler history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var runs []SchedulerRun
	for rows.Next() {
		var run SchedulerRun
		var startedAt int64
		var finishedAt sql.NullInt64
		var runError sql.NullString
		var durationMS sql.NullInt64
		if err := rows.Scan(&run.ID, &run.TaskID, &startedAt, &finishedAt, &run.Status, &runError, &durationMS); err != nil {
			return nil, fmt.Errorf("read scheduler history: %w", err)
		}
		run.StartedAt = time.Unix(startedAt, 0).UTC()
		run.DurationMS = durationMS.Int64
		if finishedAt.Valid {
			finished := time.Unix(finishedAt.Int64, 0).UTC()
			run.FinishedAt = &finished
		}
		run.Error = runError.String
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scheduler history: %w", err)
	}
	return runs, nil
}

func (s *Store) SchedulerHistoryCount(ctx context.Context, taskID string) (int64, error) {
	if strings.TrimSpace(taskID) == "" {
		return 0, errors.New("scheduler history requires a task id")
	}
	var count int64
	if err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT COUNT(*) FROM scheduler_history WHERE task_id = ?`, taskID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count scheduler history: %w", err)
	}
	return count, nil
}

func (s *Store) SetSchedulerNextRun(ctx context.Context, taskID string, next time.Time) error {
	if strings.TrimSpace(taskID) == "" || next.IsZero() {
		return errors.New("scheduler task id and next run are required")
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run = ? WHERE id = ?`, next.UTC().Unix(), taskID)
	if err != nil {
		return fmt.Errorf("save scheduler next run: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check scheduler next run update: %w", err)
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdateSchedulerSettings(ctx context.Context, taskID, schedule string, enabled bool, nextRun *time.Time) error {
	taskID = strings.TrimSpace(taskID)
	schedule = strings.TrimSpace(schedule)
	if taskID == "" || schedule == "" {
		return errors.New("scheduler task id and schedule are required")
	}
	enabledValue := 0
	if enabled {
		enabledValue = 1
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE scheduler_tasks SET schedule = ?, enabled = ?, next_run = ? WHERE id = ?`, schedule, enabledValue, unixOrNil(nextRun), taskID)
	if err != nil {
		return fmt.Errorf("update scheduler settings: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check scheduler settings update: %w", err)
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) CleanupExpiredAdminSessions(ctx context.Context, now time.Time) (int64, error) {
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("delete expired administrator sessions: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count deleted administrator sessions: %w", err)
	}
	return count, nil
}

func (s *Store) CleanupExpiredTokens(ctx context.Context, now time.Time) (int64, error) {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("delete expired API tokens: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count deleted API tokens: %w", err)
	}
	return count, nil
}

func (s *Store) StartSchedulerRun(ctx context.Context, taskID string, started time.Time) (int64, error) {
	if strings.TrimSpace(taskID) == "" {
		return 0, errors.New("scheduler task id is required")
	}
	started = started.UTC()
	if started.IsZero() {
		started = time.Now().UTC()
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin scheduler run: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'running', last_run = ?, last_error = NULL WHERE id = ?`, started.Unix(), taskID)
	if err != nil {
		return 0, fmt.Errorf("mark scheduler task running: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("check scheduler task: %w", err)
	}
	if changed != 1 {
		return 0, sql.ErrNoRows
	}
	result, err = tx.ExecContext(ctx, `INSERT INTO scheduler_history (task_id, started_at, status) VALUES (?, ?, 'running')`, taskID, started.Unix())
	if err != nil {
		return 0, fmt.Errorf("record scheduler run start: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read scheduler history id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit scheduler run start: %w", err)
	}
	return id, nil
}

func (s *Store) FinishSchedulerRun(ctx context.Context, historyID int64, taskID string, started, finished time.Time, runErr error) error {
	if historyID < 1 || strings.TrimSpace(taskID) == "" {
		return errors.New("scheduler history id and task id are required")
	}
	started = started.UTC()
	finished = finished.UTC()
	if finished.IsZero() {
		finished = time.Now().UTC()
	}
	duration := finished.Sub(started).Milliseconds()
	if duration < 0 {
		duration = 0
	}
	status := "success"
	var message any
	if runErr != nil {
		status = "failed"
		message = runErr.Error()
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin scheduler run completion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at = ?, status = ?, error = ?, duration_ms = ? WHERE id = ? AND task_id = ? AND status = 'running'`, finished.Unix(), status, message, duration, historyID, taskID)
	if err != nil {
		return fmt.Errorf("finish scheduler history: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check scheduler history update: %w", err)
	}
	if changed != 1 {
		return errors.New("scheduler run is missing or already finished")
	}
	if status == "success" {
		_, err = tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run = ?, last_status = 'success', last_error = NULL, run_count = run_count + 1 WHERE id = ?`, finished.Unix(), taskID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run = ?, last_status = 'failed', last_error = ?, fail_count = fail_count + 1 WHERE id = ?`, finished.Unix(), runErr.Error(), taskID)
	}
	if err != nil {
		return fmt.Errorf("update scheduler task result: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit scheduler run completion: %w", err)
	}
	return nil
}

func unixOrNil(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Unix()
}

func timeFromUnix(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	result := time.Unix(value.Int64, 0).UTC()
	return &result
}
