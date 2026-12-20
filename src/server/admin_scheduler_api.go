package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/scheduler"
	"github.com/webappsgo/casanon/src/storage"
)

type schedulerTaskResponse struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TaskType   string `json:"task_type"`
	Enabled    bool   `json:"enabled"`
	CanDisable bool   `json:"can_disable"`
	Schedule   string `json:"schedule"`
	LastRun    any    `json:"last_run"`
	NextRun    any    `json:"next_run"`
	LastStatus string `json:"last_status"`
	LastError  string `json:"last_error"`
	RunCount   int64  `json:"run_count"`
	FailCount  int64  `json:"fail_count"`
}

type schedulerRunResponse struct {
	ID         int64  `json:"id"`
	TaskID     string `json:"task_id"`
	StartedAt  string `json:"started_at"`
	FinishedAt any    `json:"finished_at"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

func (s *Server) adminSchedulerListAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	tasks, err := s.store.SchedulerTasks(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler status is unavailable."))
		return
	}
	result := make([]schedulerTaskResponse, 0, len(tasks))
	for _, task := range tasks {
		result = append(result, schedulerTaskData(task, s.options.Scheduler != nil && s.options.Scheduler.CanDisable(task.ID)))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tasks": result}})
}

func (s *Server) adminSchedulerDetailAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	task, ok, err := s.findSchedulerTask(r, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler status is unavailable."))
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The scheduled task does not exist."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": schedulerTaskData(task, s.options.Scheduler != nil && s.options.Scheduler.CanDisable(task.ID))})
}

func (s *Server) adminSchedulerHistoryAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	taskID := r.PathValue("id")
	if _, exists, err := s.findSchedulerTask(r, taskID); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler status is unavailable."))
		return
	} else if !exists {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The scheduled task does not exist."))
		return
	}
	page, err := parsePositiveQuery(r, "page", 1)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The page parameter must be a positive integer."))
		return
	}
	limit, err := parsePositiveQuery(r, "limit", 100)
	if err != nil || limit > 100 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The limit parameter must be between 1 and 100."))
		return
	}
	if page-1 > int(^uint(0)>>1)/limit {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The requested page is out of range."))
		return
	}
	count, err := s.store.SchedulerHistoryCount(r.Context(), taskID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler history is unavailable."))
		return
	}
	runs, err := s.store.SchedulerHistoryPage(r.Context(), taskID, limit, (page-1)*limit)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler history is unavailable."))
		return
	}
	result := make([]schedulerRunResponse, 0, len(runs))
	for _, run := range runs {
		item := schedulerRunResponse{ID: run.ID, TaskID: run.TaskID, StartedAt: run.StartedAt.Format("2006-01-02T15:04:05Z"), Status: run.Status, Error: run.Error, DurationMS: run.DurationMS}
		if run.FinishedAt != nil {
			item.FinishedAt = run.FinishedAt.Format("2006-01-02T15:04:05Z")
		}
		result = append(result, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result, "pagination": map[string]any{"page": page, "limit": limit, "total": count}})
}

func (s *Server) adminSchedulerRunAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if s.options.Scheduler == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler is unavailable."))
		return
	}
	err := s.options.Scheduler.RunNow(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, scheduler.ErrUnknownTask):
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The scheduled task does not exist."))
	case errors.Is(err, scheduler.ErrTaskRunning):
		writeJSON(w, http.StatusConflict, apiError("TASK_RUNNING", "The scheduled task is already running."))
	case errors.Is(err, scheduler.ErrTaskDisabled):
		writeJSON(w, http.StatusConflict, apiError("TASK_DISABLED", "The scheduled task is disabled."))
	case err != nil:
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "The scheduled task could not be started."))
	default:
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"started": true, "task_id": r.PathValue("id")}})
	}
}

func (s *Server) adminSchedulerSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	var input struct {
		Schedule *string `json:"schedule"`
		Enabled  *bool   `json:"enabled"`
	}
	maxBody := s.options.MaxBodySize
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide valid JSON scheduler settings."))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide one JSON scheduler settings object."))
		return
	}
	task, exists, err := s.findSchedulerTask(r, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler status is unavailable."))
		return
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The scheduled task does not exist."))
		return
	}
	if input.Schedule == nil && input.Enabled == nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "At least one scheduler setting is required."))
		return
	}
	schedule := task.Schedule
	if input.Schedule != nil {
		schedule = *input.Schedule
	}
	enabled := task.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	if err := s.updateSchedulerSettings(r.Context(), task.ID, schedule, enabled); err != nil {
		schedulerSettingsError(w, err)
		return
	}
	updated, exists, err := s.findSchedulerTask(r, task.ID)
	if err != nil || !exists {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Updated scheduler status is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": schedulerTaskData(updated, s.options.Scheduler.CanDisable(updated.ID))})
}

func (s *Server) adminSchedulerEnableAPI(w http.ResponseWriter, r *http.Request) {
	s.adminSchedulerToggleAPI(w, r, true)
}

func (s *Server) adminSchedulerDisableAPI(w http.ResponseWriter, r *http.Request) {
	s.adminSchedulerToggleAPI(w, r, false)
}

func (s *Server) adminSchedulerToggleAPI(w http.ResponseWriter, r *http.Request, enabled bool) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	task, exists, err := s.findSchedulerTask(r, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Scheduler status is unavailable."))
		return
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The scheduled task does not exist."))
		return
	}
	if err := s.updateSchedulerSettings(r.Context(), task.ID, task.Schedule, enabled); err != nil {
		schedulerSettingsError(w, err)
		return
	}
	updated, exists, err := s.findSchedulerTask(r, task.ID)
	if err != nil || !exists {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "Updated scheduler status is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": schedulerTaskData(updated, s.options.Scheduler.CanDisable(updated.ID))})
}

func (s *Server) updateSchedulerSettings(ctx context.Context, id, schedule string, enabled bool) error {
	if s.options.Scheduler == nil {
		return errors.New("scheduler unavailable")
	}
	return s.options.Scheduler.UpdateSettings(ctx, id, schedule, enabled)
}

func schedulerSettingsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scheduler.ErrUnknownTask):
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The scheduled task does not exist."))
	case errors.Is(err, scheduler.ErrTaskRunning):
		writeJSON(w, http.StatusConflict, apiError("TASK_RUNNING", "The scheduled task is running and cannot be changed."))
	case errors.Is(err, scheduler.ErrTaskRequired):
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TASK_REQUIRED", "This scheduled task cannot be disabled."))
	case err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)):
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "The scheduler settings could not be saved."))
	case errors.Is(err, scheduler.ErrInvalidSchedule):
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The schedule is invalid."))
	case err != nil:
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "The scheduler settings could not be saved."))
	}
}

func (s *Server) adminForAPIToken(w http.ResponseWriter, r *http.Request) (storage.Admin, bool) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return storage.Admin{}, false
	}
	token := bearerToken(r)
	if token != "" && s.operatorTokenMatches(token) {
		admin, err := s.store.PrimaryAdmin(r.Context())
		if err != nil {
			s.recordAuthAttempt("api_token", "failed")
			writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
			return storage.Admin{}, false
		}
		s.recordAuthAttempt("api_token", "success")
		admin.TokenScope = "global"
		return admin, true
	}
	admin, err := s.store.AdminForToken(r.Context(), token)
	if errors.Is(err, storage.ErrAdminTokenInvalid) {
		s.recordAuthAttempt("api_token", "failed")
		writeJSON(w, http.StatusUnauthorized, apiError("UNAUTHORIZED", "A valid administrator Bearer token is required."))
		return storage.Admin{}, false
	}
	if err != nil {
		s.recordAuthAttempt("api_token", "failed")
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return storage.Admin{}, false
	}
	isMCP := r.URL.Path == "/mcp" || strings.HasSuffix(r.URL.Path, "/mcp")
	if !isMCP && admin.TokenScope == "read" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.recordAuthAttempt("api_token", "blocked")
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "This token is read-only."))
		return storage.Admin{}, false
	}
	if !isMCP && admin.TokenScope == "read-write" && r.Method == http.MethodDelete {
		s.recordAuthAttempt("api_token", "blocked")
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "This token cannot delete resources."))
		return storage.Admin{}, false
	}
	s.recordAuthAttempt("api_token", "success")
	return admin, true
}

func (s *Server) findSchedulerTask(r *http.Request, id string) (storage.SchedulerTask, bool, error) {
	tasks, err := s.store.SchedulerTasks(r.Context())
	if err != nil {
		return storage.SchedulerTask{}, false, err
	}
	for _, task := range tasks {
		if task.ID == id {
			return task, true, nil
		}
	}
	return storage.SchedulerTask{}, false, nil
}

func schedulerTaskData(task storage.SchedulerTask, canDisable bool) schedulerTaskResponse {
	result := schedulerTaskResponse{ID: task.ID, Name: task.Name, TaskType: task.TaskType, Enabled: task.Enabled, CanDisable: canDisable, Schedule: task.Schedule, LastStatus: task.LastStatus, LastError: task.LastError, RunCount: task.RunCount, FailCount: task.FailCount}
	if task.LastRun != nil {
		result.LastRun = task.LastRun.Format("2006-01-02T15:04:05Z")
	}
	if task.NextRun != nil {
		result.NextRun = task.NextRun.Format("2006-01-02T15:04:05Z")
	}
	return result
}

func parsePositiveQuery(r *http.Request, key string, fallback int) (int, error) {
	value := r.URL.Query().Get(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0, errors.New("query value must be a positive integer")
	}
	return parsed, nil
}

func apiError(code, message string) map[string]any {
	return map[string]any{"ok": false, "error": map[string]string{"code": code, "message": message}}
}
