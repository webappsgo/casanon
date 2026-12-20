package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/casanon/src/storage"
)

type schedule interface {
	Next(time.Time) time.Time
}

type intervalSchedule time.Duration

func (d intervalSchedule) Next(after time.Time) time.Time {
	return after.Add(time.Duration(d))
}

type cronSchedule struct {
	minute, hour, day, month, weekday fieldSet
	location                          *time.Location
}

type fieldSet struct {
	min, max int
	values   map[int]bool
	wildcard bool
}

func (f fieldSet) matches(value int) bool { return f.values[value] }

func (s cronSchedule) Next(after time.Time) time.Time {
	// Cron schedules have minute precision. Walking absolute minutes preserves
	// timezone transitions and makes repeated wall-clock times distinguishable.
	candidate := after.Truncate(time.Minute).Add(time.Minute)
	limit := candidate.AddDate(6, 0, 0)
	previous := candidate.Add(-time.Minute)
	for candidate.Before(limit) {
		local := candidate.In(s.location)
		before := previous.In(s.location)
		_, beforeOffset := before.Zone()
		_, afterOffset := local.Zone()
		if afterOffset > beforeOffset {
			wall := time.Date(before.Year(), before.Month(), before.Day(), before.Hour(), before.Minute(), 0, 0, time.UTC)
			end := time.Date(local.Year(), local.Month(), local.Day(), local.Hour(), local.Minute(), 0, 0, time.UTC)
			for missing := wall.Add(time.Minute); missing.Before(end); missing = missing.Add(time.Minute) {
				if s.matches(missing) {
					return candidate
				}
			}
		}
		if s.matches(local) {
			if !s.repeatedWallTimeAlreadyPassed(candidate, local, after, afterOffset) {
				return candidate
			}
		}
		previous = candidate
		candidate = candidate.Add(time.Minute)
	}
	return time.Time{}
}

func (s cronSchedule) repeatedWallTimeAlreadyPassed(candidate, local, after time.Time, offset int) bool {
	for earlier := candidate.Add(-3 * time.Hour); earlier.Before(candidate); earlier = earlier.Add(time.Minute) {
		previous := earlier.In(s.location)
		_, previousOffset := previous.Zone()
		if previousOffset != offset && previous.Year() == local.Year() && previous.Month() == local.Month() &&
			previous.Day() == local.Day() && previous.Hour() == local.Hour() && previous.Minute() == local.Minute() {
			return !earlier.After(after)
		}
	}
	return false
}

func (s cronSchedule) matches(value time.Time) bool {
	if !s.minute.matches(value.Minute()) || !s.hour.matches(value.Hour()) || !s.month.matches(int(value.Month())) {
		return false
	}
	dayMatches := s.day.matches(value.Day())
	weekdayMatches := s.weekday.matches(int(value.Weekday()))
	if !s.day.wildcard && !s.weekday.wildcard {
		return dayMatches || weekdayMatches
	}
	return dayMatches && weekdayMatches
}

type Task struct {
	ID           string
	Name         string
	Type         string
	Enabled      bool
	CanDisable   bool
	RetryOnFail  bool
	RetryDelay   time.Duration
	Timeout      time.Duration
	Spec         string
	FallbackSpec string
	Run          func(context.Context) error
}

var (
	ErrUnknownTask     = errors.New("unknown scheduler task")
	ErrTaskRunning     = errors.New("scheduler task is already running")
	ErrTaskDisabled    = errors.New("scheduler task is disabled")
	ErrTaskRequired    = errors.New("scheduler task cannot be disabled")
	ErrInvalidSchedule = errors.New("invalid scheduler schedule")
)

type Options struct {
	Timezone      string
	DefaultZone   string
	CatchUpWindow time.Duration
	PollInterval  time.Duration
	Logger        *slog.Logger
}

type scheduledTask struct {
	definition Task
	schedule   schedule
	next       time.Time
	retryAt    time.Time
	retryCount int
	running    bool
}

const maxTaskRetries = 3

type Scheduler struct {
	store     *storage.Store
	zone      *time.Location
	catch     time.Duration
	poll      time.Duration
	log       *slog.Logger
	metrics   MetricObserver
	mu        sync.Mutex
	tasks     map[string]*scheduledTask
	wg        sync.WaitGroup
	heartbeat atomic.Int64
}

func (s *Scheduler) SetMetricsObserver(observer MetricObserver) {
	s.mu.Lock()
	s.metrics = observer
	s.mu.Unlock()
}

type MetricObserver interface {
	SchedulerTaskStarted(string)
	SchedulerTaskFinished(string, string, time.Duration, time.Time)
}

func New(store *storage.Store, tasks []Task, options Options) (*Scheduler, error) {
	if store == nil {
		return nil, errors.New("scheduler storage is required")
	}
	zone, err := loadTimezone(options.Timezone, options.DefaultZone, options.Logger)
	if err != nil {
		return nil, err
	}
	if options.CatchUpWindow <= 0 {
		options.CatchUpWindow = time.Hour
	}
	if options.PollInterval <= 0 {
		options.PollInterval = time.Second
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	s := &Scheduler{store: store, zone: zone, catch: options.CatchUpWindow, poll: options.PollInterval, log: options.Logger, tasks: make(map[string]*scheduledTask, len(tasks))}
	for _, task := range tasks {
		if strings.TrimSpace(task.ID) == "" || strings.TrimSpace(task.Name) == "" || strings.TrimSpace(task.Spec) == "" || task.Run == nil {
			return nil, errors.New("scheduler tasks require id, name, schedule and handler")
		}
		if task.Type == "" {
			task.Type = "global"
		}
		if task.Type != "global" && task.Type != "local" {
			return nil, fmt.Errorf("task %s has invalid task type %q", task.ID, task.Type)
		}
		if task.RetryOnFail && task.RetryDelay <= 0 {
			task.RetryDelay = 5 * time.Minute
		}
		if task.Timeout <= 0 {
			task.Timeout = time.Hour
		}
		if _, exists := s.tasks[task.ID]; exists {
			return nil, fmt.Errorf("duplicate scheduler task %q", task.ID)
		}
		schedule, err := parseSchedule(task.Spec, zone)
		if err != nil {
			if task.FallbackSpec == "" {
				return nil, fmt.Errorf("parse schedule for %s: %w", task.ID, err)
			}
			options.Logger.Warn("invalid scheduler task schedule; using default", "key", "scheduler."+task.ID+".schedule", "default", task.FallbackSpec)
			task.Spec = task.FallbackSpec
			schedule, err = parseSchedule(task.Spec, zone)
			if err != nil {
				return nil, fmt.Errorf("parse default schedule for %s: %w", task.ID, err)
			}
		}
		if interval, ok := schedule.(intervalSchedule); ok && time.Duration(interval) < 10*time.Second {
			return nil, fmt.Errorf("interval schedule for %s must be at least 10 seconds", task.ID)
		}
		s.tasks[task.ID] = &scheduledTask{definition: task, schedule: schedule}
	}
	return s, nil
}

func parseSchedule(spec string, zone *time.Location) (schedule, error) {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "@every ") {
		interval, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(spec, "@every ")))
		if err != nil || interval <= 0 {
			return nil, fmt.Errorf("invalid interval schedule %q", spec)
		}
		return intervalSchedule(interval), nil
	}
	descriptors := map[string]string{
		"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
		"@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *",
	}
	if expanded, ok := descriptors[spec]; ok {
		spec = expanded
	}
	fields := strings.Fields(spec)
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron schedule must contain five fields")
	}
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	parsed := make([]fieldSet, len(fields))
	for index, value := range fields {
		aliases := map[string]int{}
		switch index {
		case 3:
			aliases = namedValues([]string{"JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"}, 1)
		case 4:
			aliases = namedValues([]string{"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"}, 0)
		}
		set, err := parseField(value, limits[index][0], limits[index][1], aliases)
		if err != nil {
			return nil, fmt.Errorf("invalid cron field %q: %w", value, err)
		}
		if index == 4 && set.values[7] {
			set.values[0] = true
		}
		parsed[index] = set
	}
	return cronSchedule{minute: parsed[0], hour: parsed[1], day: parsed[2], month: parsed[3], weekday: parsed[4], location: zone}, nil
}

func parseField(value string, minimum, maximum int, aliases map[string]int) (fieldSet, error) {
	set := fieldSet{min: minimum, max: maximum, values: make(map[int]bool), wildcard: value == "*" || strings.HasPrefix(value, "*/")}
	for _, item := range strings.Split(value, ",") {
		parts := strings.Split(item, "/")
		if len(parts) > 2 {
			return fieldSet{}, errors.New("too many step separators")
		}
		step := 1
		if len(parts) == 2 {
			parsed, err := strconv.Atoi(parts[1])
			if err != nil || parsed < 1 {
				return fieldSet{}, errors.New("step must be a positive integer")
			}
			step = parsed
		}
		start, end := minimum, maximum
		switch {
		case parts[0] == "*":
		case strings.Contains(parts[0], "-"):
			rangeParts := strings.Split(parts[0], "-")
			if len(rangeParts) != 2 {
				return fieldSet{}, errors.New("invalid range")
			}
			var err error
			start, err = parseFieldValue(rangeParts[0], aliases)
			if err != nil {
				return fieldSet{}, errors.New("invalid range start")
			}
			end, err = parseFieldValue(rangeParts[1], aliases)
			if err != nil {
				return fieldSet{}, errors.New("invalid range end")
			}
		default:
			parsed, err := parseFieldValue(parts[0], aliases)
			if err != nil {
				return fieldSet{}, errors.New("field value is not valid for this field")
			}
			start, end = parsed, parsed
			if len(parts) == 2 {
				end = maximum
			}
		}
		if start < minimum || end > maximum || start > end {
			return fieldSet{}, errors.New("value is outside the allowed range")
		}
		for current := start; current <= end; current += step {
			set.values[current] = true
		}
	}
	if len(set.values) == 0 {
		return fieldSet{}, errors.New("field selects no values")
	}
	return set, nil
}

func namedValues(names []string, first int) map[string]int {
	values := make(map[string]int, len(names))
	for index, name := range names {
		values[name] = first + index
	}
	return values
}

func parseFieldValue(value string, aliases map[string]int) (int, error) {
	if alias, ok := aliases[strings.ToUpper(value)]; ok {
		return alias, nil
	}
	return strconv.Atoi(value)
}

func loadTimezone(value, fallback string, logger *slog.Logger) (*time.Location, error) {
	if value == "" {
		value = "America/New_York"
	}
	if logger == nil {
		logger = slog.Default()
	}
	zone, err := time.LoadLocation(value)
	if err == nil {
		return zone, nil
	}
	if fallback == "" {
		fallback = "America/New_York"
	}
	logger.Warn("invalid scheduler timezone; using default", "key", "scheduler.timezone", "value", value, "default", fallback)
	zone, fallbackErr := time.LoadLocation(fallback)
	if fallbackErr == nil {
		return zone, nil
	}
	logger.Warn("scheduler default timezone unavailable; using UTC", "key", "scheduler.timezone", "default", fallback, "fallback", "UTC")
	zone, utcErr := time.LoadLocation("UTC")
	if utcErr != nil {
		return nil, fmt.Errorf("load UTC timezone: %w", utcErr)
	}
	return zone, nil
}

func (s *Scheduler) Start(ctx context.Context) error {
	persisted, err := s.store.SchedulerTasks(ctx)
	if err != nil {
		return err
	}
	state := make(map[string]storage.SchedulerTask, len(persisted))
	for _, task := range persisted {
		state[task.ID] = task
	}
	now := time.Now().In(s.zone)
	var catchups []struct {
		task *scheduledTask
		at   time.Time
	}
	var registered []string
	s.mu.Lock()
	ids := make([]string, 0, len(s.tasks))
	for id := range s.tasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		task := s.tasks[id]
		saved, exists := state[id]
		if exists {
			if parsed, parseErr := parseSchedule(saved.Schedule, s.zone); parseErr == nil {
				task.schedule = parsed
				task.definition.Spec = saved.Schedule
			}
			task.definition.Enabled = saved.Enabled
		}
		registered = append(registered, id)
		task.next = time.Time{}
		var nextRun *time.Time
		if task.definition.Enabled {
			task.next = task.schedule.Next(now)
			if exists && saved.NextRun != nil {
				if saved.NextRun.After(now) {
					task.next = saved.NextRun.In(s.zone)
				} else if now.Sub(*saved.NextRun) <= s.catch {
					catchups = append(catchups, struct {
						task *scheduledTask
						at   time.Time
					}{task, *saved.NextRun})
				}
			}
			nextRun = &task.next
		}
		if err := s.store.SaveSchedulerTask(ctx, storage.SchedulerTask{ID: id, Name: task.definition.Name, TaskType: task.definition.Type, Enabled: task.definition.Enabled, Schedule: task.definition.Spec, LastRun: saved.LastRun, NextRun: nextRun, LastStatus: saved.LastStatus, LastError: saved.LastError, RunCount: saved.RunCount, FailCount: saved.FailCount}); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	s.mu.Unlock()
	s.log.Info("scheduler started", "tasks", strings.Join(registered, ","))
	s.heartbeat.Store(time.Now().UnixNano())
	sort.Slice(catchups, func(i, j int) bool { return catchups[i].at.Before(catchups[j].at) })
	var previous <-chan struct{}
	for _, missed := range catchups {
		done := make(chan struct{})
		_ = s.dispatch(ctx, missed.task, missed.at, previous, done)
		previous = done
	}
	s.wg.Add(1)
	go s.loop(ctx)
	return nil
}

func (s *Scheduler) loop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.due(ctx, now.In(s.zone))
			s.heartbeat.Store(time.Now().UnixNano())
		}
	}
}

// Heartbeat returns the time the scheduler loop last completed a poll.
func (s *Scheduler) Heartbeat() time.Time {
	if s == nil {
		return time.Time{}
	}
	value := s.heartbeat.Load()
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(0, value)
}

func (s *Scheduler) due(ctx context.Context, now time.Time) {
	type pendingTask struct {
		task  *scheduledTask
		run   time.Time
		retry bool
	}
	s.mu.Lock()
	var due []pendingTask
	for _, task := range s.tasks {
		if task.definition.Enabled && !task.running && !task.retryAt.IsZero() && !task.retryAt.After(now) {
			due = append(due, pendingTask{task: task, run: task.retryAt, retry: true})
			task.retryAt = time.Time{}
		}
		if task.definition.Enabled && !task.next.After(now) {
			due = append(due, pendingTask{task: task, run: task.next})
			task.next = task.schedule.Next(task.next)
			if err := s.store.SetSchedulerNextRun(ctx, task.definition.ID, task.next); err != nil {
				s.log.Error("scheduled task next run could not be saved", "task", task.definition.ID, "error", err)
			}
		}
	}
	s.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].run.Before(due[j].run) })
	for _, pending := range due {
		if err := s.dispatch(ctx, pending.task, pending.run, nil, nil); errors.Is(err, ErrTaskRunning) && pending.retry {
			s.mu.Lock()
			if !pending.task.running && pending.task.retryAt.IsZero() {
				pending.task.retryAt = time.Now().Add(s.poll)
			}
			s.mu.Unlock()
		}
	}
}

func (s *Scheduler) RunNow(ctx context.Context, taskID string) error {
	s.mu.Lock()
	task, exists := s.tasks[taskID]
	s.mu.Unlock()
	if !exists {
		return ErrUnknownTask
	}
	return s.dispatch(ctx, task, time.Now().In(s.zone), nil, nil)
}

func (s *Scheduler) CanDisable(taskID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[taskID]
	return exists && task.definition.CanDisable
}

func (s *Scheduler) UpdateSettings(ctx context.Context, taskID, spec string, enabled bool) error {
	spec = strings.TrimSpace(spec)
	s.mu.Lock()
	defer s.mu.Unlock()
	task, exists := s.tasks[taskID]
	if !exists {
		return ErrUnknownTask
	}
	if !enabled && !task.definition.CanDisable {
		return ErrTaskRequired
	}
	if task.running {
		return ErrTaskRunning
	}
	parsed, err := parseSchedule(spec, s.zone)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSchedule, err)
	}
	if interval, ok := parsed.(intervalSchedule); ok && time.Duration(interval) < 10*time.Second {
		return fmt.Errorf("%w: interval must be at least 10 seconds", ErrInvalidSchedule)
	}
	var next *time.Time
	if enabled {
		value := parsed.Next(time.Now().In(s.zone))
		if value.IsZero() {
			return errors.New("scheduler schedule has no upcoming run")
		}
		next = &value
	}
	if err := s.store.UpdateSchedulerSettings(ctx, taskID, spec, enabled, next); err != nil {
		return err
	}
	task.definition.Spec = spec
	task.definition.Enabled = enabled
	task.schedule = parsed
	task.next = time.Time{}
	if next != nil {
		task.next = *next
	}
	return nil
}

func (s *Scheduler) dispatch(ctx context.Context, task *scheduledTask, scheduled time.Time, after <-chan struct{}, done chan struct{}) error {
	s.mu.Lock()
	if task.running {
		s.mu.Unlock()
		if done != nil {
			close(done)
		}
		return ErrTaskRunning
	}
	if !task.definition.Enabled {
		s.mu.Unlock()
		if done != nil {
			close(done)
		}
		return ErrTaskDisabled
	}
	task.running = true
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			task.running = false
			s.mu.Unlock()
			if done != nil {
				close(done)
			}
		}()
		if after != nil {
			select {
			case <-ctx.Done():
				return
			case <-after:
			}
		}
		started := time.Now().UTC()
		if s.metrics != nil {
			s.metrics.SchedulerTaskStarted(task.definition.ID)
		}
		metricStatus := "failed"
		defer func() {
			if s.metrics != nil {
				s.metrics.SchedulerTaskFinished(task.definition.ID, metricStatus, time.Since(started), time.Now().UTC())
			}
		}()
		historyID, err := s.store.StartSchedulerRun(ctx, task.definition.ID, started)
		if err != nil {
			s.log.Warn("scheduled task could not start", "task", task.definition.ID, "error", err)
			return
		}
		taskContext, cancel := context.WithTimeout(ctx, task.definition.Timeout)
		err = invoke(taskContext, task.definition.Run)
		cancel()
		finished := time.Now().UTC()
		if finishErr := s.store.FinishSchedulerRun(ctx, historyID, task.definition.ID, started, finished, err); finishErr != nil {
			s.log.Error("scheduled task result could not be saved", "task", task.definition.ID, "error", finishErr)
			return
		}
		if err == nil {
			metricStatus = "success"
		}
		var retryAt time.Time
		retriesExhausted := false
		retryNumber := 0
		s.mu.Lock()
		if err == nil || !task.definition.RetryOnFail {
			task.retryCount = 0
			task.retryAt = time.Time{}
		} else if task.retryCount < maxTaskRetries {
			task.retryCount++
			retryNumber = task.retryCount
			retryAt = finished.Add(retryBackoff(task.definition.RetryDelay, retryNumber))
			task.retryAt = retryAt
		} else {
			task.retryCount = 0
			task.retryAt = time.Time{}
			retriesExhausted = true
		}
		s.mu.Unlock()
		if err != nil && retriesExhausted {
			s.log.Error("scheduled task retries exhausted", "task", task.definition.ID, "scheduled_at", scheduled, "retries", maxTaskRetries, "error", err)
		} else if err != nil && !retryAt.IsZero() {
			s.log.Warn("scheduled task failed; retry scheduled", "task", task.definition.ID, "scheduled_at", scheduled, "retry_at", retryAt, "retry", retryNumber, "error", err)
		} else if err != nil {
			s.log.Warn("scheduled task failed", "task", task.definition.ID, "scheduled_at", scheduled, "error", err)
		} else {
			s.log.Debug("scheduled task completed", "task", task.definition.ID, "scheduled_at", scheduled, "duration", finished.Sub(started))
		}
	}()
	return nil
}

func retryBackoff(delay time.Duration, retry int) time.Duration {
	factor := time.Duration(1 << (retry - 1))
	maximum := time.Duration(1<<63 - 1)
	if delay > maximum/factor {
		return maximum
	}
	return delay * factor
}

func invoke(ctx context.Context, run func(context.Context) error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("task panicked: %v", recovered)
		}
	}()
	return run(ctx)
}

func (s *Scheduler) Wait() {
	s.wg.Wait()
}
